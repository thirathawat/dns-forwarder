package dnsmsg

import (
	"bytes"
	"strings"
	"testing"
)

const header = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

func TestParseHeader(t *testing.T) {
	got, err := ParseHeader([]byte("\x12\x34\x96\x03\x00\x01\x00\x02\x00\x03\x00\x04"))
	if err != nil {
		t.Fatalf("ParseHeader() error = %v", err)
	}
	if got.ID != 0x1234 {
		t.Errorf("ID = %#x, want 0x1234", got.ID)
	}
	if !got.IsResponse() {
		t.Error("IsResponse() = false, want true")
	}
	if got.Opcode() != 2 {
		t.Errorf("Opcode() = %d, want 2", got.Opcode())
	}
	if !got.IsTruncated() {
		t.Error("IsTruncated() = false, want true")
	}
	if got.RCode() != RCodeNameError {
		t.Errorf("RCode() = %d, want %d", got.RCode(), RCodeNameError)
	}

	query, err := ParseHeader([]byte(header))
	if err != nil {
		t.Fatalf("ParseHeader() error = %v", err)
	}
	if query.IsResponse() || query.IsTruncated() || query.Opcode() != OpcodeQuery || query.RCode() != RCodeSuccess {
		t.Errorf("ParseHeader(query) = %+v, want a plain query", query)
	}
}

func TestParseHeaderRejectsShortMessage(t *testing.T) {
	if _, err := ParseHeader([]byte(header[:11])); err == nil {
		t.Error("ParseHeader(11 bytes) error = nil, want an error")
	}
}

func TestHeaderReply(t *testing.T) {
	tests := map[string]struct {
		flags string
		want  string
	}{
		"keeps recursion desired and checking disabled": {flags: "\x01\x10", want: "\x81\x91"},
		"keeps the opcode":                    {flags: "\x10\x00", want: "\x90\x81"},
		"drops flags that describe an answer": {flags: "\x06\xef", want: "\x80\x81"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h, err := ParseHeader([]byte("\x12\x34" + tt.flags + "\x00\x01\x00\x02\x00\x03\x00\x04"))
			if err != nil {
				t.Fatalf("ParseHeader() error = %v", err)
			}
			want := "\x12\x34" + tt.want + strings.Repeat("\x00", 8)
			if got := h.Reply(RCodeFormatError); string(got) != want {
				t.Errorf("Reply(RCodeFormatError) = %x, want %x", got, want)
			}
		})
	}
}

func TestParseMessage(t *testing.T) {
	msg := []byte(header + "\x03NAS\x04home\x00\x00\x1c\x00\x01")
	query, err := ParseMessage(msg)
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}
	want := Question{Name: "\x03nas\x04home\x00", Type: TypeAAAA, Class: ClassIN}
	if query.Question != want {
		t.Errorf("Question = %+v, want %+v", query.Question, want)
	}
	if query.Header.ID != 0x1234 {
		t.Errorf("Header.ID = %#x, want 0x1234", query.Header.ID)
	}
}

func TestParseMessageAcceptsNameLimits(t *testing.T) {
	label := "\x3f" + strings.Repeat("a", 63)
	tests := map[string]string{
		"root":            "\x00",
		"non-ASCII label": "\x02\xc3\x89\x00",
		"255-byte name":   strings.Repeat(label, 3) + "\x3d" + strings.Repeat("a", 61) + "\x00",
	}
	for name, wire := range tests {
		t.Run(name, func(t *testing.T) {
			query, err := ParseMessage([]byte(header + wire + "\x00\x01\x00\x01"))
			if err != nil {
				t.Fatalf("ParseMessage() error = %v", err)
			}
			if string(query.Question.Name) != wire {
				t.Errorf("Name = %q, want %q", query.Question.Name, wire)
			}
		})
	}
}

func TestParseMessageRejectsMalformedMessage(t *testing.T) {
	label := "\x3f" + strings.Repeat("a", 63)
	noQuestions := strings.Replace(header, "\x00\x01\x00\x00", "\x00\x00\x00\x00", 1)
	twoQuestions := strings.Replace(header, "\x00\x01\x00\x00", "\x00\x02\x00\x00", 1)
	question := "\x03nas\x00\x00\x01\x00\x01"
	tests := map[string]string{
		"short header":         header[:11],
		"no questions":         noQuestions + question,
		"two questions":        twoQuestions + question + question,
		"missing question":     header,
		"unterminated name":    header + "\x03nas",
		"label cut short":      header + "\x05nas",
		"compression pointer":  header + "\xc0\x0c\x00\x01\x00\x01",
		"reserved label type":  header + "\x40" + strings.Repeat("a", 64) + "\x00\x00\x01\x00\x01",
		"256-byte name":        header + strings.Repeat(label, 3) + "\x3e" + strings.Repeat("a", 62) + "\x00\x00\x01\x00\x01",
		"type and class short": header + "\x03nas\x00\x00\x01\x00",
	}
	for name, msg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseMessage([]byte(msg)); err == nil {
				t.Errorf("ParseMessage(%x) error = nil, want an error", msg)
			}
		})
	}
}

func TestMessageReply(t *testing.T) {
	question := "\x03NAS\x04home\x00\x00\x01\x00\x01"
	opt := "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
	msg := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" + question + opt)
	original := bytes.Clone(msg)
	query, err := ParseMessage(msg)
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}
	want := "\x12\x34\x81\x82\x00\x01\x00\x00\x00\x00\x00\x00" + question
	if got := query.Reply(RCodeServerFailure); string(got) != want {
		t.Errorf("Reply(RCodeServerFailure) = %x, want %x", got, want)
	}
	if !bytes.Equal(msg, original) {
		t.Errorf("Reply changed the query to %x, want %x", msg, original)
	}
}

func TestMessageWithID(t *testing.T) {
	fields := "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x03NAS\x00\x00\x01\x00\x01"
	opt := "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
	query, err := ParseMessage([]byte("\x12\x34" + fields + opt))
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}
	got := query.WithID(0xabcd)
	if want := "\xab\xcd" + fields + opt; string(got.Bytes()) != want || got.Header.ID != 0xabcd {
		t.Errorf("WithID(0xabcd) = %x with header ID %#x, want %x", got.Bytes(), got.Header.ID, want)
	}
	if want := "\x12\x34" + fields + opt; string(query.Bytes()) != want {
		t.Errorf("WithID changed the original to %x, want %x", query.Bytes(), want)
	}
}

func TestMessageIsAnsweredBy(t *testing.T) {
	query, err := ParseMessage([]byte(header + "\x03NAS\x00\x00\x01\x00\x01"))
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}
	counts := "\x00\x01\x00\x00\x00\x00\x00\x00"
	tests := map[string]struct {
		reply string
		want  bool
	}{
		"same question":             {reply: "\x12\x34\x81\x80" + counts + "\x03NAS\x00\x00\x01\x00\x01", want: true},
		"question in other case":    {reply: "\x12\x34\x81\x80" + counts + "\x03nas\x00\x00\x01\x00\x01", want: true},
		"other ID":                  {reply: "\x12\x35\x81\x80" + counts + "\x03NAS\x00\x00\x01\x00\x01"},
		"query instead of response": {reply: "\x12\x34\x01\x00" + counts + "\x03NAS\x00\x00\x01\x00\x01"},
		"other name":                {reply: "\x12\x34\x81\x80" + counts + "\x03nat\x00\x00\x01\x00\x01"},
		"other type":                {reply: "\x12\x34\x81\x80" + counts + "\x03NAS\x00\x00\x1c\x00\x01"},
		"other class":               {reply: "\x12\x34\x81\x80" + counts + "\x03NAS\x00\x00\x01\x00\x03"},
		"message that is cut short": {reply: "\x12\x34"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := query.IsAnsweredBy([]byte(tt.reply)); got != tt.want {
				t.Errorf("IsAnsweredBy(%x) = %t, want %t", tt.reply, got, tt.want)
			}
		})
	}
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte(header + "\x03nas\x04home\x00\x00\x01\x00\x01"))
	f.Add([]byte(header + "\xc0\x0c\x00\x01\x00\x01"))
	f.Fuzz(func(t *testing.T, msg []byte) {
		query, err := ParseMessage(msg)
		if err != nil {
			return
		}
		reply := query.Reply(RCodeServerFailure)
		header, err := ParseHeader(reply)
		if err != nil {
			t.Fatalf("ParseHeader(reply %x) error = %v", reply, err)
		}
		if !header.IsResponse() || header.ID != query.Header.ID || header.RCode() != RCodeServerFailure {
			t.Errorf("reply header = %+v, want a server failure for query %#x", header, query.Header.ID)
		}
		echoed, err := ParseMessage(reply)
		if err != nil || echoed.Question != query.Question {
			t.Errorf("reply question = %+v, %v, want %+v", echoed.Question, err, query.Question)
		}
	})
}
