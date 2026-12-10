package parser

import "testing"

var standardMCPMethods = []string{
	"initialize",
	"ping",
	"notifications/initialized",
	"notifications/cancelled",
	"notifications/progress",
	"notifications/message",
	"notifications/roots/list_changed",
	"notifications/resources/updated",
	"notifications/resources/list_changed",
	"notifications/tools/list_changed",
	"notifications/prompts/list_changed",
	"roots/list",
	"tools/list",
	"tools/call",
	"resources/list",
	"resources/read",
	"resources/templates/list",
	"resources/subscribe",
	"resources/unsubscribe",
	"prompts/list",
	"prompts/get",
	"logging/setLevel",
	"completion/complete",
	"sampling/createMessage",
	"elicitation/create",
}

func TestStandardMethodsAreKnownAndParse(t *testing.T) {
	p := NewMCPParser()
	for _, m := range standardMCPMethods {
		if !knownMCPMethods[m] {
			t.Errorf("%s missing from knownMCPMethods", m)
		}
		// Methods that require params get an object; the rest go without.
		raw := `{"jsonrpc":"2.0","method":"` + m + `","params":{"name":"x","uri":"file:///tmp/x","messages":[]}}`
		if _, err := p.Parse([]byte(raw)); err != nil {
			t.Errorf("%s should parse: %v", m, err)
		}
	}
}

func TestMalformedMethodNamesStillRejected(t *testing.T) {
	p := NewMCPParser()
	for _, m := range []string{"notifications/roots/made_up/extra", "notifications//initialized", "/ping", "toolz/\u00e9", "bad method"} {
		raw := `{"jsonrpc":"2.0","id":1,"method":"` + m + `"}`
		if _, err := p.Parse([]byte(raw)); err == nil {
			t.Errorf("method %q should be rejected", m)
		}
	}
}
