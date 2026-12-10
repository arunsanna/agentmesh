package main

import (
	"strings"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/metrics"
)

// toolMessage is a tools/call request for the named tool.
func toolMessage(id, tool string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"symbol":"ABC"}}}`
}

func tradeMessage(id string) string { return toolMessage(id, "get_stock_price") }

func mtlsRefused(reason string) float64 {
	return counterValue(metrics.GetMetrics().MTLSRefused.WithLabelValues(reason))
}

// expectRefused asserts the proxy closes the connection without any reply
// and that nothing reached the upstream.
func expectRefused(t *testing.T, c *client, up *fakeUpstream) {
	t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(testTimeout))
	_, _ = c.conn.Write([]byte(tradeMessage("1")))
	_ = c.conn.SetReadDeadline(time.Now().Add(testTimeout))
	var m map[string]interface{}
	if err := c.dec.Decode(&m); err == nil {
		t.Fatalf("a refused client must get no reply, got %v", m)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(up.messages()); n != 0 {
		t.Fatalf("upstream received %d messages from a refused client", n)
	}
	if up.connCount() != 0 {
		t.Fatalf("upstream was contacted for a refused client")
	}
}

// Acceptance 6a: two callers behind one proxy get their own registry rule.
func TestMTLSCallersGetTheirOwnRules(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	up := newFakeUpstream(t, echoResult)
	addr := startMTLSProxy(t, up.ln.Addr().String(), ca, GatewayMode, "")

	trading, _, _ := ca.issue(t, tradingID)
	email, _, _ := ca.issue(t, emailID)
	tc := dialTLS(t, addr, ca, &trading)
	ec := dialTLS(t, addr, ca, &email)

	tc.send(t, tradeMessage("11"))
	reply := tc.next(t)
	if _, isErr := errorCode(reply); isErr {
		t.Fatalf("the trading agent may call get_stock_price, got %v", reply)
	}

	ec.send(t, tradeMessage("12"))
	reply = ec.next(t)
	if code, ok := errorCode(reply); !ok || code != codeDenied {
		t.Fatalf("the email agent must be denied get_stock_price, got %v", reply)
	}
	if msg, _ := reply["error"].(map[string]interface{})["message"].(string); !strings.Contains(msg, emailID) {
		t.Fatalf("denial should name the caller identity, got %q", msg)
	}

	waitForMessages(up, 1)
	time.Sleep(100 * time.Millisecond)
	got := up.messages()
	if len(got) != 1 || !strings.Contains(got[0], `"id":11`) {
		t.Fatalf("upstream must see only the trading agent's call, saw %q", got)
	}
}

// Acceptance 6a: an identity outside the registry gets the default rule and
// one outside the trusted domain is denied.
func TestMTLSUnregisteredAndForeignIdentities(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	up := newFakeUpstream(t, echoResult)
	addr := startMTLSProxy(t, up.ln.Addr().String(), ca, GatewayMode, "")

	for _, id := range []string{"spiffe://agentmesh.io/agent/unknown", "spiffe://other.example/agent/x"} {
		cert, _, _ := ca.issue(t, id)
		c := dialTLS(t, addr, ca, &cert)
		c.send(t, toolMessage("21", "send_email"))
		reply := c.next(t)
		if code, ok := errorCode(reply); !ok || code != codeDenied {
			t.Fatalf("%s must be denied send_email, got %v", id, reply)
		}
	}
	if n := len(up.messages()); n != 0 {
		t.Fatalf("upstream saw %d messages", n)
	}
}

// Acceptance 3 and 6b: clients that fail the handshake never reach policy or
// the upstream, and the refusal is counted.
func TestMTLSRefusesBadClients(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	otherCA := newTestCA(t, "other-ca")

	cases := []struct {
		name   string
		reason string
		td     string
		cert   func(t *testing.T) *tlsCert
	}{
		{"no certificate", "no_certificate", "", func(*testing.T) *tlsCert { return nil }},
		{"untrusted authority", "untrusted", "", func(t *testing.T) *tlsCert {
			c, _, _ := otherCA.issue(t, tradingID)
			return &c
		}},
		{"no SPIFFE URI SAN", "bad_identity", "", func(t *testing.T) *tlsCert {
			c, _, _ := ca.issue(t)
			return &c
		}},
		{"two URI SANs", "bad_identity", "", func(t *testing.T) *tlsCert {
			c, _, _ := ca.issue(t, tradingID, emailID)
			return &c
		}},
		{"other trust domain", "bad_identity", "agentmesh.io", func(t *testing.T) *tlsCert {
			c, _, _ := ca.issue(t, "spiffe://other.example/agent/x")
			return &c
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newFakeUpstream(t, echoResult)
			addr := startMTLSProxy(t, up.ln.Addr().String(), ca, GatewayMode, tc.td)
			before := mtlsRefused(tc.reason)
			c := dialTLS(t, addr, ca, tc.cert(t))
			expectRefused(t, c, up)
			if got := mtlsRefused(tc.reason); got != before+1 {
				t.Fatalf("refused counter %q = %v, want %v", tc.reason, got, before+1)
			}
		})
	}
}

// Acceptance 6a: a configured trust domain admits its own callers.
func TestMTLSTrustDomainAdmitsMembers(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	up := newFakeUpstream(t, echoResult)
	addr := startMTLSProxy(t, up.ln.Addr().String(), ca, GatewayMode, "agentmesh.io")
	cert, _, _ := ca.issue(t, tradingID)
	c := dialTLS(t, addr, ca, &cert)
	c.send(t, tradeMessage("31"))
	if _, isErr := errorCode(c.next(t)); isErr {
		t.Fatal("a caller from the configured trust domain must be admitted")
	}
}

// Acceptance 6c: gateway start-up rule.
func TestValidateMTLSOptions(t *testing.T) {
	files := mtlsOptions{Enabled: true, CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}
	cases := []struct {
		name     string
		mode     DeploymentMode
		opts     mtlsOptions
		wantErr  bool
		wantWarn bool
	}{
		{"gateway plain is refused", GatewayMode, mtlsOptions{}, true, false},
		{"gateway with mtls files", GatewayMode, files, false, false},
		{"gateway with mtls via workload api", GatewayMode, mtlsOptions{Enabled: true, SpiffeSocket: "unix:///x"}, false, false},
		{"gateway insecure flag warns", GatewayMode, mtlsOptions{InsecureNoMTLS: true}, false, true},
		{"sidecar plain is fine", SidecarMode, mtlsOptions{}, false, false},
		{"sidecar with mtls files", SidecarMode, files, false, false},
		{"mtls and insecure conflict", GatewayMode, mtlsOptions{Enabled: true, InsecureNoMTLS: true, SpiffeSocket: "s"}, true, false},
		{"mtls without material", SidecarMode, mtlsOptions{Enabled: true}, true, false},
		{"partial files", SidecarMode, mtlsOptions{Enabled: true, CertFile: "c"}, true, false},
		{"files without mtls", SidecarMode, mtlsOptions{CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}, true, false},
		{"bad trust domain", SidecarMode, mtlsOptions{Enabled: true, SpiffeSocket: "s", TrustDomain: "not a domain"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			warn, err := validateMTLSOptions(tc.mode, tc.opts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
			if (warn != "") != tc.wantWarn {
				t.Fatalf("warning = %q, want warning %v", warn, tc.wantWarn)
			}
		})
	}
}

// Acceptance 4 and 6d: with mutual TLS off the listener is plain TCP and
// behaves as before.
func TestMTLSOffBehavesAsBefore(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	c.send(t, `{"jsonrpc":"2.0","id":41,"method":"ping"}`)
	if _, isErr := errorCode(c.next(t)); isErr {
		t.Fatal("ping must be forwarded")
	}
	c.send(t, tradeMessage("42"))
	reply := c.next(t)
	if code, ok := errorCode(reply); !ok || code != codeDenied {
		t.Fatalf("a tool call without identity is denied as on main, got %v", reply)
	}
}