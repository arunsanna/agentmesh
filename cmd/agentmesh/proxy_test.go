package main

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
)

// Acceptance 1: unparseable client messages never reach the upstream.
func TestUnparseableClientMessagesAreNotForwarded(t *testing.T) {
	cases := map[string]string{
		"invalid json":          `{"jsonrpc":"2.0","id":1,"method":}`,
		"wrong version":         `{"jsonrpc":"1.0","id":1,"method":"tools/list"}`,
		"bad method":            `{"jsonrpc":"2.0","id":1,"method":"not a method"}`,
		"tools/call bad params": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":"oops"}}`,
		"tools/call no name":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
		"batch array":           `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			up := newFakeUpstream(t, echoResult)
			addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
			c := dial(t, addr)

			before := rejectedCount("client", "unparseable")
			c.send(t, input)
			reply := c.next(t)
			if code, ok := errorCode(reply); !ok || code != codeInvalidRequest {
				t.Fatalf("expected JSON-RPC error %d, got %v", codeInvalidRequest, reply)
			}
			ensureOnlyPingForwarded(t, up, c)
			if got := rejectedCount("client", "unparseable"); got != before+1 {
				t.Fatalf("rejected counter = %v, want %v", got, before+1)
			}
		})
	}
}

// Acceptance 2: every parsed request is evaluated, not only tools/call.
func TestNonToolMethodsAreEvaluated(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	c.send(t, `{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///etc/shadow"}}`)
	reply := c.next(t)
	if code, ok := errorCode(reply); !ok || code != codeDenied {
		t.Fatalf("resources/read of a sensitive path must be denied, got %v", reply)
	}
	if id, _ := reply["id"].(float64); id != 7 {
		t.Fatalf("deny must carry the request id 7, got %v", reply["id"])
	}

	// A denied notification (no id) is dropped without a reply.
	c.send(t, `{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"file:///etc/shadow"}}`)
	ensureOnlyPingForwarded(t, up, c)
}

// Acceptance 2: an evaluation error blocks the message (fail closed).
func TestEvaluationErrorFailsClosed(t *testing.T) {
	// A cancelled context makes the policy evaluation return an error.
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{policy: engine, mode: SidecarMode}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	msg, err := parser.NewMCPParser().Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	if allowed, _ := p.checkMessage(ctx, msg, "local"); allowed {
		t.Fatal("evaluation error must deny")
	}
}

// Acceptance 3: upstream responses are evaluated; blocked ones keep their id.
func TestResponsesAreInspected(t *testing.T) {
	up := newFakeUpstream(t, func(msg string) string {
		if strings.Contains(msg, `"id":1`) {
			return `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}`
		}
		if strings.Contains(msg, `"id":2`) {
			return `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"-----BEGIN RSA PRIVATE KEY-----\nMIIEplaceholder\n-----END RSA PRIVATE KEY-----"}]}}`
		}
		return ""
	})
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if m := c.next(t); m["result"] == nil {
		t.Fatalf("clean response must be forwarded, got %v", m)
	}

	c.send(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	blocked := c.next(t)
	if code, ok := errorCode(blocked); !ok || code != codeBlocked {
		t.Fatalf("response with a private key must be blocked, got %v", blocked)
	}
	if id, _ := blocked["id"].(float64); id != 2 {
		t.Fatalf("blocked response must carry the original id 2, got %v", blocked["id"])
	}
	if blocked["result"] != nil {
		t.Fatal("blocked response must not leak the result")
	}
}

// Acceptance 3: an upstream message that cannot be parsed is not forwarded.
// Every case runs: each one is the answer to its own ping.
func TestUnparseableUpstreamResponseIsNotForwarded(t *testing.T) {
	cases := map[string]string{
		"bad version":   `{"jsonrpc":"1.0","id":1,"result":{"secret":"x"}}`,
		"invalid json":  `{"jsonrpc":"2.0","id":1,"result":}`,
		"not an object": `["x"]`,
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			up := newFakeUpstream(t, func(string) string { return bad })
			addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
			c := dial(t, addr)

			before := rejectedCount("upstream", "unparseable")
			c.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
			reply := c.next(t)
			if code, ok := errorCode(reply); !ok || code != codeInvalidRequest {
				t.Fatalf("expected JSON-RPC error %d, got %v", codeInvalidRequest, reply)
			}
			if reply["result"] != nil {
				t.Fatal("unparseable response must not be forwarded")
			}
			if got := rejectedCount("upstream", "unparseable"); got != before+1 {
				t.Fatalf("rejected counter = %v, want %v", got, before+1)
			}
		})
	}
}

// Acceptance 4: a message split across TCP writes and several messages in one
// write are each handled correctly.
func TestFramingIgnoresReadBoundaries(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	msg := `{"jsonrpc":"2.0","id":11,"method":"ping","params":{"text":"a } \" { b"}}`
	half := len(msg) / 2
	c.send(t, msg[:half])
	time.Sleep(100 * time.Millisecond)
	c.send(t, msg[half:])
	if m := c.next(t); m["result"] == nil {
		t.Fatalf("split message must be forwarded and answered, got %v", m)
	}

	both := `{"jsonrpc":"2.0","id":12,"method":"ping"}` + "\n" + `{"jsonrpc":"2.0","id":13,"method":"ping"}`
	c.send(t, both)
	seen := map[float64]bool{}
	for i := 0; i < 2; i++ {
		m := c.next(t)
		id, _ := m["id"].(float64)
		seen[id] = true
	}
	if !seen[12] || !seen[13] {
		t.Fatalf("both messages in one write must be answered, saw %v", seen)
	}
	if got := waitForMessages(up, 3); len(got) != 3 {
		t.Fatalf("upstream must see exactly 3 messages, saw %d: %q", len(got), got)
	}
}

// Acceptance 4: the same holds for upstream responses split across writes.
func TestUpstreamResponseSplitAcrossWrites(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		// The readiness probe in startProxy also opens an upstream
		// connection, so serve every accepted connection.
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
					return
				}
				resp := `{"jsonrpc":"2.0","id":21,"result":{"text":"split"}}`
				_, _ = c.Write([]byte(resp[:20]))
				time.Sleep(100 * time.Millisecond)
				_, _ = c.Write([]byte(resp[20:]))
				time.Sleep(2 * time.Second)
			}()
		}
	}()
	addr := startProxy(t, ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)
	c.send(t, `{"jsonrpc":"2.0","id":21,"method":"ping"}`+"\n")
	if m := c.next(t); m["result"] == nil {
		t.Fatalf("split response must arrive whole, got %v", m)
	}
}

// Acceptance 4: an oversize message is rejected, not passed through.
func TestOversizeMessageIsRejected(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), 256)
	c := dial(t, addr)

	before := rejectedCount("client", "oversize")
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` +
		strings.Repeat("A", 1024) + `"}}}`
	c.send(t, big)
	reply := c.next(t)
	if code, ok := errorCode(reply); !ok || code != codeInvalidRequest {
		t.Fatalf("oversize message must get an error, got %v", reply)
	}
	if got := up.messages(); len(got) != 0 {
		t.Fatalf("oversize message reached the upstream: %d messages", len(got))
	}
	if got := rejectedCount("client", "oversize"); got != before+1 {
		t.Fatalf("oversize counter = %v, want %v", got, before+1)
	}
}

// Acceptance 5: each client connection gets its own upstream connection, and
// the handler returns only after both directions have ended.
func TestEachClientGetsItsOwnUpstreamConnection(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)

	time.Sleep(200 * time.Millisecond) // let the readiness probe's upstream connection register
	baseline := up.connCount()

	for i := 0; i < 3; i++ {
		c := dial(t, addr)
		c.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		c.next(t)
		_ = c.conn.Close()
	}
	// Three sequential clients (the old pool would have reused one) and a
	// fourth concurrent with the first.
	a := dial(t, addr)
	a.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	a.next(t)
	b := dial(t, addr)
	b.send(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	b.next(t)

	if got := up.connCount() - baseline; got != 5 {
		t.Fatalf("upstream connections = %d, want 5 (one per client)", got)
	}
}

func TestHandleConnectionReturnsAfterBothDirectionsEnd(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		upstreamAddr:   up.ln.Addr().String(),
		parser:         parser.NewMCPParser(),
		policy:         engine,
		mode:           SidecarMode,
		requestTimeout: 60 * time.Second,
		maxMessageSize: defaultMaxMessageSize,
		agentConns:     make(map[string]int),
	}
	clientSide, proxySide := net.Pipe()
	returned := make(chan struct{})
	go func() {
		p.handleConnection(context.Background(), proxySide)
		close(returned)
	}()
	_ = clientSide.Close()
	select {
	case <-returned:
	case <-time.After(testTimeout):
		t.Fatal("handleConnection did not return after the client went away")
	}
}
