package parser

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxScanDepth matches the nesting limit of encoding/json.
const maxScanDepth = 10000

// allowedTopLevel is the complete set of top-level members a message may
// carry. Any other key, including a case variant of one of these, is refused
// because readers disagree on how to treat it.
var allowedTopLevel = map[string]bool{
	"jsonrpc": true, "id": true, "method": true,
	"params": true, "result": true, "error": true,
}

// paramFields lists, per method, the params members the parser reads. A key
// that differs from one of them only in letter case is refused.
var paramFields = map[string][]string{
	"tools/call":             {"name", "arguments"},
	"prompts/get":            {"name", "arguments"},
	"resources/read":         {"uri"},
	"sampling/createMessage": {"messages", "modelPreferences", "systemPrompt", "maxTokens"},
}

// scanStrict walks the whole message and refuses anything two JSON readers
// could interpret differently: a non-object message, a duplicate key in any
// object, a top-level key outside allowedTopLevel, or trailing data. It
// returns the set of top-level keys present.
func scanStrict(data []byte) (map[string]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("invalid JSON-RPC: message must be an object")
	}
	top := map[string]bool{}
	if err := walkObject(dec, 0, top); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid JSON-RPC: data after message")
	}
	return top, nil
}

// walkObject reads members up to the closing brace. top receives the keys of
// the top-level object (depth 0) and is unused below it.
func walkObject(dec *json.Decoder, depth int, top map[string]bool) error {
	if depth > maxScanDepth {
		return errors.New("invalid JSON-RPC: nesting too deep")
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid JSON-RPC: %w", err)
		}
		key, _ := kt.(string)
		if seen[key] {
			return fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		if depth == 0 {
			if !allowedTopLevel[key] {
				return fmt.Errorf("unexpected top-level key %q", key)
			}
			top[key] = true
		}
		if err := walkValue(dec, depth+1); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return fmt.Errorf("invalid JSON-RPC: %w", err)
	}
	return nil
}

func walkValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON-RPC: %w", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' {
		return walkObject(dec, depth, nil)
	}
	if depth > maxScanDepth {
		return errors.New("invalid JSON-RPC: nesting too deep")
	}
	for dec.More() {
		if err := walkValue(dec, depth+1); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // closing bracket
		return fmt.Errorf("invalid JSON-RPC: %w", err)
	}
	return nil
}

// checkParamKeys refuses params whose keys differ only in letter case from a
// field the parser reads for this method (for example NAME or Arguments).
func checkParamKeys(method string, params json.RawMessage) error {
	fields, ok := paramFields[method]
	if !ok {
		return nil
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(params, &members) != nil {
		return nil // not an object; the typed parse reports it
	}
	for key := range members {
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return fmt.Errorf("params key %q differs only in case from %q", key, f)
			}
		}
	}
	return nil
}
