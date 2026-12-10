package main

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestMessageReaderFraming(t *testing.T) {
	stream := `{"a":"} \" ]"}` + "\n  " + `[1,{"b":[2]}]` + `{"c":1}`
	// OneByteReader splits the stream at every byte.
	mr := newMessageReader(iotest.OneByteReader(strings.NewReader(stream)), 1024)
	want := []string{`{"a":"} \" ]"}`, `[1,{"b":[2]}]`, `{"c":1}`}
	for _, w := range want {
		got, err := mr.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if string(got) != w {
			t.Fatalf("got %q, want %q", got, w)
		}
	}
	if _, err := mr.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want io.EOF between messages, got %v", err)
	}
}

func TestMessageReaderErrors(t *testing.T) {
	if _, err := newMessageReader(strings.NewReader(`{"a":1`), 1024).Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated message: got %v", err)
	}
	if _, err := newMessageReader(strings.NewReader(`hello`), 1024).Next(); !errors.Is(err, errBadFraming) {
		t.Errorf("non-JSON start: got %v", err)
	}
	if _, err := newMessageReader(strings.NewReader(`{"a":"`+strings.Repeat("x", 100)+`"}`), 32).Next(); !errors.Is(err, errMessageTooLarge) {
		t.Errorf("oversize: got %v", err)
	}
}
