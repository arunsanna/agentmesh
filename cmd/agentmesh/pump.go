package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/rs/zerolog/log"
)

// JSON-RPC error codes used by the proxy.
const (
	codeInvalidRequest = -32600
	codeDenied         = -32000
	codeBlocked        = -32001
)

// writeMessage forwards one complete message in a single write, followed by a
// newline so line-delimited peers see a message boundary.
func writeMessage(conn net.Conn, data []byte) error {
	out := make([]byte, 0, len(data)+1)
	out = append(out, data...)
	out = append(out, '\n')
	_, err := conn.Write(out)
	return err
}

// sendError writes a JSON-RPC error carrying the given raw id (null if empty).
func sendError(conn net.Conn, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	})
	if err != nil {
		log.Error().Err(err).Msg("Failed to marshal error response")
		return
	}
	if err := writeMessage(conn, data); err != nil {
		log.Debug().Err(err).Msg("Failed to send error response")
	}
}

// rejectMessage logs and counts a message dropped before policy evaluation
// and tells the peer on replyTo.
func (p *Proxy) rejectMessage(direction string, replyTo net.Conn, agentID, reason string, cause error) {
	log.Warn().
		Err(cause).
		Str("direction", direction).
		Str("agent", agentID).
		Str("reason", reason).
		Msg("Message REJECTED before policy evaluation, not forwarded")
	if p.metrics != nil {
		p.metrics.RecordMessageRejected(direction, reason)
	}
	sendError(replyTo, nil, codeInvalidRequest, "Invalid request: message rejected by proxy ("+reason+")")
}

// framingFailure handles an error from messageReader.Next. It reports whether
// the error was a framing failure (the connection cannot continue).
func (p *Proxy) framingFailure(direction string, replyTo net.Conn, agentID string, err error) {
	switch {
	case errors.Is(err, errMessageTooLarge):
		p.rejectMessage(direction, replyTo, agentID, "oversize", err)
	case errors.Is(err, errBadFraming):
		p.rejectMessage(direction, replyTo, agentID, "bad_framing", err)
	case errors.Is(err, io.ErrUnexpectedEOF):
		p.rejectMessage(direction, replyTo, agentID, "truncated", err)
	}
}

// screen decides one parsed message: a request or notification goes through
// checkMessage, a response through checkResponse. It reports whether the
// message may be forwarded; on a denial it answers the party waiting on it.
func (p *Proxy) screen(ctx context.Context, msg *parser.MCPMessage, size int, agentID string, sender, receiver net.Conn) bool {
	if msg.IsResponse() {
		allowed, reason := p.checkResponse(ctx, msg, size, agentID)
		if !allowed {
			// The receiver is waiting for this answer: give it an error
			// carrying the original id instead.
			sendError(receiver, msg.RawID(), codeBlocked, fmt.Sprintf("Response blocked: %s", reason))
		}
		return allowed
	}
	allowed, reason := p.checkMessage(ctx, msg, agentID)
	if !allowed && msg.ID != nil { // notifications get no reply
		sendError(sender, msg.RawID(), codeDenied, fmt.Sprintf("Access denied: %s", reason))
	}
	return allowed
}

// proxyWithPolicy forwards client messages upstream. Each complete message is
// parsed under the strict checks and evaluated by the policy engine; nothing
// is forwarded without an allow decision. Messages the parser rejects are
// dropped.
func (p *Proxy) proxyWithPolicy(ctx context.Context, src, dst net.Conn, agentID string) error {
	mr := newMessageReader(src, p.maxMessageSize)
	for {
		// Set read deadline to prevent slowloris attacks: a whole message
		// must arrive within the request timeout
		if p.requestTimeout > 0 {
			if err := src.SetReadDeadline(time.Now().Add(p.requestTimeout)); err != nil {
				log.Debug().Err(err).Msg("Failed to set read deadline")
			}
		}

		data, err := mr.Next()
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				log.Debug().Str("agent", agentID).Msg("Connection read timeout (slowloris protection)")
			}
			p.framingFailure("client", src, agentID, err)
			return err
		}

		msg, parseErr := p.parser.ParseMessage(data)
		if parseErr != nil {
			p.rejectMessage("client", src, agentID, "unparseable", parseErr)
			continue
		}
		if !p.screen(ctx, msg, len(data), agentID, src, dst) {
			continue
		}
		if err := writeMessage(dst, data); err != nil {
			return err
		}
	}
}

// proxyWithResponseInspection forwards upstream messages to the client.
// Responses are evaluated with method response/inspect; a blocked response is
// replaced by an error carrying the original id. Requests and notifications
// the upstream initiates are evaluated like client messages. A message that
// cannot be parsed is dropped.
func (p *Proxy) proxyWithResponseInspection(ctx context.Context, src, dst net.Conn, agentID string) error {
	mr := newMessageReader(src, p.maxMessageSize)
	for {
		data, err := mr.Next()
		if err != nil {
			p.framingFailure("upstream", dst, agentID, err)
			return err
		}

		msg, parseErr := p.parser.ParseMessage(data)
		if parseErr != nil {
			p.rejectMessage("upstream", dst, agentID, "unparseable", parseErr)
			continue
		}
		if !p.screen(ctx, msg, len(data), agentID, src, dst) {
			continue
		}
		if err := writeMessage(dst, data); err != nil {
			return err
		}
	}
}
