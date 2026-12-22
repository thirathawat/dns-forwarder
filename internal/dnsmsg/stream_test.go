package dnsmsg

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestWriteMessage(t *testing.T) {
	msg := strings.Repeat("a", 258)
	var stream bytes.Buffer
	if err := WriteMessage(&stream, []byte(msg)); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if want := "\x01\x02" + msg; stream.String() != want {
		t.Errorf("WriteMessage() wrote %x, want %x", stream.String(), want)
	}
}

func TestWriteMessageRejectsOversizedMessage(t *testing.T) {
	var stream bytes.Buffer
	if err := WriteMessage(&stream, make([]byte, 65536)); err == nil {
		t.Error("WriteMessage(65536 bytes) error = nil, want an error")
	}
	if stream.Len() > 0 {
		t.Errorf("WriteMessage(65536 bytes) wrote %d bytes, want none", stream.Len())
	}
}

func TestReadMessage(t *testing.T) {
	stream := strings.NewReader("\x00\x02ab\x00\x01c")
	for _, want := range []string{"ab", "c"} {
		got, err := ReadMessage(stream)
		if err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		if string(got) != want {
			t.Errorf("ReadMessage() = %q, want %q", got, want)
		}
	}
	if _, err := ReadMessage(stream); !errors.Is(err, io.EOF) {
		t.Errorf("ReadMessage() at the end error = %v, want %v", err, io.EOF)
	}
}

func TestReadMessageRejectsShortStream(t *testing.T) {
	for _, stream := range []string{"\x00", "\x00\x02", "\x00\x02a"} {
		if _, err := ReadMessage(strings.NewReader(stream)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("ReadMessage(%q) error = %v, want %v", stream, err, io.ErrUnexpectedEOF)
		}
	}
}
