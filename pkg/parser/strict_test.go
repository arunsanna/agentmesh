package parser

import "testing"

func TestStrictRejectsAmbiguousMessages(t *testing.T) {
	cases := map[string]string{
		"case-variant METHOD":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"},"METHOD":"ping"}`,
		"case-variant PARAMS":      `{"jsonrpc":"2.0","id":1,"method":"ping","PARAMS":{}}`,
		"case-variant Id":          `{"jsonrpc":"2.0","Id":1,"method":"ping"}`,
		"unknown top-level key":    `{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}`,
		"duplicate method":         `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}`,
		"duplicate id":             `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`,
		"duplicate via escape":     `{"jsonrpc":"2.0","id":1,"method":"ping","\u006dethod":"tools/list"}`,
		"nested duplicate":         `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"k":1,"k":2}}}`,
		"duplicate in array":       `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":[{"a":1,"a":2}]}}`,
		"case-variant name":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","NAME":"b"}}`,
		"case-variant arguments":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Arguments":{}}}`,
		"case-variant prompt name": `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"a","Name":"b"}}`,
		"case-variant uri":         `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"a","URI":"b"}}`,
		"case-variant sampling":    `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"SystemPrompt":"x"}}`,
		"kelvin sign folds to k":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","\u212Aey":1,"arguments":{}},"x":1}`,
		"method with result":       `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
		"method with error":        `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":1,"message":"m"}}`,
		"method with null result":  `{"jsonrpc":"2.0","id":1,"method":"ping","result":null}`,
		"neither method nor reply": `{"jsonrpc":"2.0","id":1}`,
		"trailing data":            `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		"array":                    `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
	}
	p := NewMCPParser()
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if msg, err := p.ParseMessage([]byte(in)); err == nil {
				t.Fatalf("expected an error, parsed %+v", msg)
			}
		})
	}
}

func TestStrictAcceptsValidMessages(t *testing.T) {
	p := NewMCPParser()
	cases := map[string]bool{ // input -> is a response
		`{"jsonrpc":"2.0","id":9007199254740993123,"method":"tools/call","params":{"name":"a","arguments":{"Name":"ok","path":"/x"}}}`: false,
		`{"jsonrpc":"2.0","method":"ping"}`:                            false,
		`{"jsonrpc":"2.0","id":"s","result":{"Roots":[]}}`:             true,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"m"}}`:   true,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"NAME":1}}`: false,
	}
	for in, resp := range cases {
		msg, err := p.ParseMessage([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if msg.IsResponse() != resp {
			t.Fatalf("%s: IsResponse = %v, want %v", in, msg.IsResponse(), resp)
		}
	}
}

func TestParseAndParseResponseKeepTheirContracts(t *testing.T) {
	p := NewMCPParser()
	if _, err := p.Parse([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); err == nil {
		t.Fatal("Parse must reject a message with no method")
	}
	if _, err := p.ParseResponse([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); err == nil {
		t.Fatal("ParseResponse must reject a request")
	}
}
