package parser

import "testing"

func TestParseResponse(t *testing.T) {
	p := NewMCPParser()

	valid := map[string]string{
		"result":      `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`,
		"null result": `{"jsonrpc":"2.0","id":2,"result":null}`,
		"error":       `{"jsonrpc":"2.0","id":"abc","error":{"code":-32601,"message":"nope"}}`,
	}
	for name, in := range valid {
		t.Run(name, func(t *testing.T) {
			msg, err := p.ParseResponse([]byte(in))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(msg.RawID()) == 0 {
				t.Error("response id must be kept")
			}
		})
	}

	invalid := map[string]string{
		"bad json":      `{"jsonrpc":"2.0","id":1,"result":`,
		"wrong version": `{"jsonrpc":"1.0","id":1,"result":{}}`,
		"has method":    `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
		"no payload":    `{"jsonrpc":"2.0","id":1}`,
		"batch":         `[{"jsonrpc":"2.0","id":1,"result":{}}]`,
	}
	for name, in := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := p.ParseResponse([]byte(in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestRawIDKeepsLargeIntegers(t *testing.T) {
	msg, err := NewMCPParser().ParseResponse([]byte(`{"jsonrpc":"2.0","id":9007199254740993,"result":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(msg.RawID()); got != "9007199254740993" {
		t.Fatalf("RawID = %s, want the id exactly as sent", got)
	}
}

func TestParseStillRejectsBatchAndResponses(t *testing.T) {
	p := NewMCPParser()
	for _, in := range []string{
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
	} {
		if _, err := p.Parse([]byte(in)); err == nil {
			t.Errorf("Parse must reject %s", in)
		}
	}
}
