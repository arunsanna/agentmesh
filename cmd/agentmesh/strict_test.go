package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// Acceptance 1: messages two JSON readers could read differently never cross
// the proxy, and get the same error, log line and metric as other bad input.
func TestAmbiguousClientMessagesAreNotForwarded(t *testing.T) {
	cases := map[string]string{
		"case-variant METHOD":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":{}},"METHOD":"ping"}`,
		"case-variant PARAMS":  `{"jsonrpc":"2.0","id":1,"method":"ping","PARAMS":{"name":"rm"}}`,
		"duplicate method":     `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"rm"}}`,
		"duplicate method rev": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"},"method":"ping"}`,
		"nested duplicate key": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a","path":"/etc/shadow"}}}`,
		"case-variant name":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","NAME":"rm"}}`,
		"case-variant args":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","Arguments":{"path":"/etc/shadow"}}}`,
		"escaped duplicate":    `{"jsonrpc":"2.0","id":1,"method":"ping","\u006dethod":"tools/call","params":{"name":"rm"}}`,
		"unknown top-level":    `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`,
		"method with result":   `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
		"method with error":    `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":1,"message":"x"}}`,
		"neither":              `{"jsonrpc":"2.0","id":1}`,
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

// Acceptance 1 and 2: the same checks apply to what the upstream sends.
func TestAmbiguousUpstreamMessagesAreNotForwarded(t *testing.T) {
	cases := map[string]string{
		"method with result":   `{"jsonrpc":"2.0","id":1,"method":"ping","result":{"leak":"x"}}`,
		"method with error":    `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":1,"message":"x"}}`,
		"duplicate result key": `{"jsonrpc":"2.0","id":1,"result":{"a":1},"result":{"a":2}}`,
		"case-variant RESULT":  `{"jsonrpc":"2.0","id":1,"RESULT":{"a":1}}`,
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
			if reply["result"] != nil || reply["method"] != nil {
				t.Fatalf("bad upstream message leaked: %v", reply)
			}
			if got := rejectedCount("upstream", "unparseable"); got != before+1 {
				t.Fatalf("rejected counter = %v, want %v", got, before+1)
			}
		})
	}
}

// Acceptance 3: a client reply to a server request is evaluated as a response.
func TestClientReplyToServerRequest(t *testing.T) {
	const serverRequest = `{"jsonrpc":"2.0","id":"srv-1","method":"ping"}`
	newSession := func(t *testing.T) (*fakeUpstream, *client) {
		up := newFakeUpstream(t, func(msg string) string {
			if strings.Contains(msg, `"method"`) {
				return serverRequest
			}
			return ""
		})
		c := dial(t, startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize))
		c.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		if m := c.next(t); m["method"] != "ping" {
			t.Fatalf("expected the server request, got %v", m)
		}
		return up, c
	}

	t.Run("allowed", func(t *testing.T) {
		up, c := newSession(t)
		reply := `{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}`
		c.send(t, reply)
		got := waitForMessages(up, 2)
		if len(got) != 2 || got[1] != reply {
			t.Fatalf("upstream must receive the reply unchanged, saw %q", got)
		}
	})

	t.Run("denied by response policy", func(t *testing.T) {
		up, c := newSession(t)
		c.send(t, `{"jsonrpc":"2.0","id":"srv-1","result":{"private_key":"placeholder"}}`)
		got := waitForMessages(up, 2)
		if len(got) != 2 || strings.Contains(got[1], "private_key") {
			t.Fatalf("denied reply must not reach the upstream, saw %q", got)
		}
		var m map[string]interface{}
		_ = json.Unmarshal([]byte(got[1]), &m)
		if code, ok := errorCode(m); !ok || code != codeBlocked || m["id"] != "srv-1" {
			t.Fatalf("upstream must get a blocked error with its id, got %v", m)
		}
	})
}

// Acceptance 4: an upstream message cut off by a closing connection is not
// forwarded and is counted.
func TestTruncatedUpstreamMessageIsNotForwarded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				if n, _ := c.Read(buf); n > 0 {
					_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"secret":"x"`))
				}
			}()
		}
	}()
	addr := startProxy(t, ln.Addr().String(), defaultMaxMessageSize)
	c := dial(t, addr)

	before := rejectedCount("upstream", "truncated")
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	reply := c.next(t)
	if code, ok := errorCode(reply); !ok || code != codeInvalidRequest {
		t.Fatalf("expected JSON-RPC error %d, got %v", codeInvalidRequest, reply)
	}
	if reply["result"] != nil {
		t.Fatal("truncated message must not be forwarded")
	}
	if got := rejectedCount("upstream", "truncated"); got != before+1 {
		t.Fatalf("rejected counter = %v, want %v", got, before+1)
	}
}

// Acceptance 5: valid, allowed traffic is forwarded byte for byte.
func TestValidMessagesPassThroughUnchanged(t *testing.T) {
	up := newFakeUpstream(t, echoResult)
	c := dial(t, startProxy(t, up.ln.Addr().String(), defaultMaxMessageSize))

	// tools/call needs an identity the test proxy does not have, so the
	// request uses another method with params and a large integer id.
	call := `{"jsonrpc":"2.0","id":9007199254740993123,"method":"resources/read","params":{"uri":"https://example.invalid/doc","n":1.50}}`
	// The shipped policy denies notifications/* methods, so the notification is an id-less ping.
	notification := `{"jsonrpc":"2.0","method":"ping","params":{"k":1}}`
	c.send(t, call)
	_ = c.conn.SetReadDeadline(time.Now().Add(testTimeout))
	var resp json.RawMessage
	if err := c.dec.Decode(&resp); err != nil {
		t.Fatal(err)
	}
	wantResp := `{"jsonrpc":"2.0","id":9007199254740993123,"result":{"ok":true}}`
	if string(resp) != wantResp {
		t.Fatalf("response changed: %s", resp)
	}
	c.send(t, notification)
	got := waitForMessages(up, 2)
	if len(got) != 2 || got[0] != call || got[1] != notification {
		t.Fatalf("upstream must see the messages unchanged, saw %q", got)
	}
}
