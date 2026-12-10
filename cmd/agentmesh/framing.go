package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// defaultMaxMessageSize is the default limit for one JSON-RPC message (1 MiB).
const defaultMaxMessageSize = 1 << 20

var (
	// errMessageTooLarge means a message grew past the configured maximum.
	errMessageTooLarge = errors.New("message exceeds maximum size")
	// errBadFraming means the stream does not start a JSON object or array,
	// so there is no way to find where the message ends.
	errBadFraming = errors.New("stream does not start with a JSON object or array")
)

// messageReader reads one complete JSON value (an object or an array) at a
// time from a stream. Message boundaries come from the JSON structure, never
// from read boundaries: a message split across several reads is reassembled and
// several messages in one read are returned one by one.
//
// It only finds where a value ends; it does not validate it. Validation is the
// parser's job, so a balanced but invalid value is returned for the caller to
// reject.
type messageReader struct {
	r   *bufio.Reader
	max int
}

func newMessageReader(r io.Reader, maxSize int) *messageReader {
	if maxSize <= 0 {
		maxSize = defaultMaxMessageSize
	}
	return &messageReader{r: bufio.NewReaderSize(r, 32*1024), max: maxSize}
}

// Next returns the bytes of the next complete top-level JSON value.
// It returns io.EOF when the stream ends between messages and
// io.ErrUnexpectedEOF when it ends in the middle of one.
func (mr *messageReader) Next() ([]byte, error) {
	// Skip whitespace between messages.
	var first byte
	for {
		b, err := mr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		first = b
		break
	}
	if first != '{' && first != '[' {
		return nil, errBadFraming
	}

	buf := make([]byte, 0, 512)
	buf = append(buf, first)
	depth := 1
	inString := false
	escaped := false

	for depth > 0 {
		b, err := mr.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		buf = append(buf, b)
		if len(buf) > mr.max {
			return nil, fmt.Errorf("%w (%d bytes)", errMessageTooLarge, mr.max)
		}

		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			depth++
		case b == '}' || b == ']':
			depth--
		}
	}
	return buf, nil
}
