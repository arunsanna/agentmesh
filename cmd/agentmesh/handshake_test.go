package main

import (
	"strings"
	"testing"
)

// A standard MCP client start-up (initialize, notifications/initialized, ping,
// tools/list) crosses the proxy with the shipped policy, and a made-up method
// is still denied.
func TestMCPHandshakePassesProxy(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	addr := startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	steps := []struct {
		name  string
		msg   string
		reply bool
	}{
		{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`, true},
		{"notifications/initialized", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, false},
		{"ping", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, true},
		{"tools/list", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, true},
	}
	for i, s := range steps {
		c.send(t, s.msg+"\n")
		if s.reply {
			m := c.next(t)
			if m["error"] != nil || m["result"] == nil {
				t.Fatalf("%s must be forwarded and answered, got %v", s.name, m)
			}
		}
		got := waitForMessages(up, i+1)
		if len(got) != i+1 || !strings.Contains(got[i], `"method":"`+s.name+`"`) {
			t.Fatalf("upstream must see %s as message %d, saw %q", s.name, i+1, got)
		}
	}

	c.send(t, `{"jsonrpc":"2.0","id":4,"method":"notifications/made_up"}`+"\n")
	m := c.next(t)
	if code, ok := errorCode(m); !ok || code != codeDenied {
		t.Fatalf("made-up method must be denied, got %v", m)
	}
	if got := len(up.messages()); got != len(steps) {
		t.Fatalf("made-up method must not reach the upstream, upstream saw %d messages", got)
	}
}
