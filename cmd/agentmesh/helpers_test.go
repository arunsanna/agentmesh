package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/metrics"
	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

const testTimeout = 30 * time.Second

// fakeUpstream is a real TCP server that records every message it receives
// and answers each request with a canned response.
type fakeUpstream struct {
	ln       net.Listener
	mu       sync.Mutex
	received []string
	conns    int
	// respond maps a received message to the raw bytes to send back
	// (empty: send nothing).
	respond func(msg string) string
	wg      sync.WaitGroup
}

func newFakeUpstream(t *testing.T, respond func(string) string) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeUpstream{ln: ln, respond: respond}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
			f.wg.Add(1)
			go f.serve(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		f.wg.Wait()
	})
	return f
}

func (f *fakeUpstream) serve(c net.Conn) {
	defer f.wg.Done()
	defer func() { _ = c.Close() }()
	dec := json.NewDecoder(c)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return
		}
		f.mu.Lock()
		f.received = append(f.received, string(raw))
		f.mu.Unlock()
		if f.respond != nil {
			if out := f.respond(string(raw)); out != "" {
				if _, err := c.Write([]byte(out)); err != nil {
					return
				}
			}
		}
	}
}

func (f *fakeUpstream) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.received...)
}

func (f *fakeUpstream) connCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

// startProxy starts the real Proxy on a loopback port in front of upstream.
func startProxy(t *testing.T, upstream string, maxSize int) string {
	t.Helper()
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("load policies: %v", err)
	}
	// Reserve a free port, then let the proxy listen on it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	p := &Proxy{
		listenAddr:     addr,
		upstreamAddr:   upstream,
		parser:         parser.NewMCPParser(),
		policy:         engine,
		metrics:        metrics.GetMetrics(),
		mode:           SidecarMode,
		maxAgents:      10,
		requestTimeout: 60 * time.Second,
		maxMessageSize: maxSize,
		agentConns:     make(map[string]int),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for i := 0; i < 100; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("proxy did not start listening")
	return ""
}

// client is a test client reading complete JSON values from the proxy.
type client struct {
	conn net.Conn
	dec  *json.Decoder
}

func dial(t *testing.T, addr string) *client {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &client{conn: c, dec: json.NewDecoder(bufio.NewReader(c))}
}

func (c *client) send(t *testing.T, s string) {
	t.Helper()
	if _, err := c.conn.Write([]byte(s)); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// next reads one JSON value from the proxy as a generic map.
func (c *client) next(t *testing.T) map[string]interface{} {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(testTimeout))
	var m map[string]interface{}
	if err := c.dec.Decode(&m); err != nil {
		t.Fatalf("expected a message from the proxy: %v", err)
	}
	return m
}

func errorCode(m map[string]interface{}) (float64, bool) {
	e, ok := m["error"].(map[string]interface{})
	if !ok {
		return 0, false
	}
	code, ok := e["code"].(float64)
	return code, ok
}

// waitForMessages polls until the upstream has seen n messages or times out.
func waitForMessages(f *fakeUpstream, n int) []string {
	deadline := time.Now().Add(testTimeout)
	for time.Now().Before(deadline) {
		if got := f.messages(); len(got) >= n {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f.messages()
}

func echoResult(msg string) string {
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal([]byte(msg), &m)
	if len(m.ID) == 0 {
		return ""
	}
	return `{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":{"ok":true}}`
}

// ensureOnlyPingForwarded sends a ping after the bad input and asserts the
// upstream saw only the ping, i.e. the bad input never crossed the proxy.
func ensureOnlyPingForwarded(t *testing.T, f *fakeUpstream, c *client) {
	t.Helper()
	c.send(t, `{"jsonrpc":"2.0","id":900,"method":"ping"}`)
	// Drain until the ping reply arrives.
	for {
		m := c.next(t)
		if id, _ := m["id"].(float64); id == 900 {
			break
		}
	}
	got := f.messages()
	if len(got) != 1 || !strings.Contains(got[0], `"id":900`) {
		t.Fatalf("upstream must see only the ping, saw %q", got)
	}
}

func counterValue(c prometheus.Counter) float64 {
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		return -1
	}
	return m.GetCounter().GetValue()
}

func rejectedCount(direction, reason string) float64 {
	return counterValue(metrics.GetMetrics().MessagesRejected.WithLabelValues(direction, reason))
}
