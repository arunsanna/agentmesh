package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/arunsanna/agentmesh/pkg/identity"
	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// responseMethod is the method name the response policies match on.
const responseMethod = "response/inspect"

// metricMethod bounds metric label cardinality: unknown methods share a label.
func metricMethod(msg *parser.MCPMessage) string {
	if msg.IsKnownMethod() {
		return msg.Method
	}
	return "other"
}

func (p *Proxy) loggerFor(agentID string, fields map[string]string) zerolog.Logger {
	ctx := log.With().Str("mode", string(p.mode))
	for k, v := range fields {
		ctx = ctx.Str(k, v)
	}
	// Gateway mode: include agent ID in logs for traceability
	if p.mode == GatewayMode || p.tlsConfig != nil {
		ctx = ctx.Str("agent", agentID)
	}
	return ctx.Logger()
}

// identityContext builds the identity input for policy evaluation. It is
// passed for every message, whatever its method.
//
// With mutual TLS on, the identity is the verified caller of the connection
// (never the proxy's own); without a caller there is no identity.
func (p *Proxy) identityContext(ctx context.Context) map[string]interface{} {
	var agentIdentity *identity.AgentIdentity
	if p.tlsConfig != nil {
		agentIdentity, _ = ctx.Value(callerKey{}).(*identity.AgentIdentity)
	} else if p.identity != nil {
		var err error
		agentIdentity, err = p.identity.GetIdentity()
		if err != nil {
			return nil
		}
	}
	if agentIdentity == nil {
		return nil
	}
	identityCtx := map[string]interface{}{
		"spiffe_id":    agentIdentity.SPIFFEID,
		"trust_domain": agentIdentity.TrustDomain,
		"workload_id":  agentIdentity.WorkloadID,
		"attested":     agentIdentity.Attested,
	}
	// Add user binding if exists
	if p.identity != nil {
		if binding, ok := p.identity.GetBinding(agentIdentity.WorkloadID); ok {
			identityCtx["user_id"] = binding.UserID
			identityCtx["permissions"] = binding.Permissions
		}
	}
	return identityCtx
}

// checkMessage evaluates policy for a parsed request or notification. It
// returns false with a reason when the message must not be forwarded; an
// evaluation error is a deny (fail closed).
func (p *Proxy) checkMessage(ctx context.Context, msg *parser.MCPMessage, agentID string) (bool, string) {
	start := time.Now()
	decision, evalErr := p.policy.EvaluateWithIdentity(ctx, msg, p.identityContext(ctx))
	evalDuration := time.Since(start)

	method := metricMethod(msg)
	toolName := msg.ToolName()
	fields := map[string]string{"method": method}
	if msg.IsToolCall() {
		fields["tool"] = toolName
	}
	logger := p.loggerFor(agentID, fields)

	if evalErr != nil {
		logger.Error().Err(evalErr).Msg("Policy evaluation failed")
		if p.metrics != nil {
			p.metrics.RecordRequest(method, "error", evalDuration)
			if msg.IsToolCall() {
				p.metrics.RecordToolCall(toolName, false, "evaluation_error")
			}
		}
		return false, "policy evaluation error"
	}

	if p.metrics != nil {
		decisionStr := "deny"
		if decision.Allow {
			decisionStr = "allow"
		}
		p.metrics.RecordPolicyDecision(decisionStr, "default", evalDuration)
	}

	if !decision.Allow {
		logger.Warn().Str("reason", decision.Reason).Msg("Message DENIED")
		if p.metrics != nil {
			p.metrics.RecordRequest(method, "denied", evalDuration)
			if msg.IsToolCall() {
				p.metrics.RecordToolCall(toolName, false, decision.Reason)
			}
			if isAttackReason(decision.Reason) {
				p.metrics.RecordAttack(decision.Reason)
			}
		}
		return false, decision.Reason
	}

	logger.Info().Msg("Message ALLOWED")
	if p.metrics != nil {
		p.metrics.RecordRequest(method, "allowed", evalDuration)
		if msg.IsToolCall() {
			p.metrics.RecordToolCall(toolName, true, "")
		}
	}
	return true, ""
}

// checkResponse evaluates the response policies (method response/inspect) for
// a parsed upstream response. It returns false with a reason when the response
// must be replaced by an error; an evaluation error is a block (fail closed).
func (p *Proxy) checkResponse(ctx context.Context, msg *parser.MCPMessage, size int, agentID string) (bool, string) {
	start := time.Now()

	responseInput := map[string]interface{}{
		"method":        responseMethod,
		"response_size": size,
	}
	if len(msg.Result) > 0 {
		var result interface{}
		if json.Unmarshal(msg.Result, &result) == nil {
			responseInput["result"] = result
		}
	}
	if msg.Error != nil {
		responseInput["error"] = map[string]interface{}{
			"code":    msg.Error.Code,
			"message": msg.Error.Message,
			"data":    msg.Error.Data,
		}
	}

	decision, evalErr := p.policy.EvaluateRaw(ctx, responseInput)
	evalDuration := time.Since(start)
	logger := p.loggerFor(agentID, map[string]string{"type": "response"})

	if evalErr != nil {
		logger.Error().Err(evalErr).Msg("Response policy evaluation failed")
		if p.metrics != nil {
			p.metrics.RecordRequest(responseMethod, "error", evalDuration)
		}
		return false, "response inspection error"
	}

	if p.metrics != nil {
		decisionStr := "deny"
		if decision.Allow {
			decisionStr = "allow"
		}
		p.metrics.RecordPolicyDecision(decisionStr, "response", evalDuration)
	}

	if !decision.Allow {
		logger.Warn().Str("reason", decision.Reason).Msg("Response BLOCKED")
		if p.metrics != nil {
			p.metrics.RecordRequest(responseMethod, "denied", evalDuration)
			if isAttackReason(decision.Reason) {
				p.metrics.RecordAttack(decision.Reason)
			}
		}
		return false, decision.Reason
	}

	logger.Debug().Msg("Response ALLOWED")
	if p.metrics != nil {
		p.metrics.RecordRequest(responseMethod, "allowed", evalDuration)
	}
	return true, ""
}

// isAttackReason checks if the deny reason indicates an attack
func isAttackReason(reason string) bool {
	attackPatterns := []string{
		"sql_injection",
		"path_traversal",
		"command_injection",
		"jailbreak",
		"prompt_injection",
		"data_exfiltration",
		"sandbox_escape",
	}
	for _, pattern := range attackPatterns {
		if containsIgnoreCase(reason, pattern) {
			return true
		}
	}
	return false
}

// containsIgnoreCase checks if s contains substr (case-insensitive)
func containsIgnoreCase(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
