package dnsmsg

import (
	"strings"
	"testing"
	"time"
)

const (
	replyQuestion = "\x03nas\x04home\x00\x00\x01\x00\x01"
	address300    = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\xa8\x01\x0a"
	address60     = "\x03nas\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\xa8\x01\x0b"
	alias         = "\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x02\xc0\x10"
	opt           = "\x00\x00\x29\x04\xd0\x00\x00\x00\x07\x00\x00"
	// soaData has a minimum of 30 seconds.
	soaData = "\x00\x16\x00\x00" + "\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x1e"
	soa120  = "\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x78" + soaData
	soa10   = "\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x0a" + soaData
)

func TestReplyLifetime(t *testing.T) {
	const success, nameError = "\x12\x34\x81\x80\x00\x01", "\x12\x34\x81\x83\x00\x01"
	tests := map[string]struct {
		msg  string
		want time.Duration
	}{
		"lowest TTL in any section": {msg: success + "\x00\x01\x00\x00\x00\x01" + replyQuestion + address300 + address60, want: time.Minute},
		"OPT record has no TTL":     {msg: success + "\x00\x01\x00\x00\x00\x01" + replyQuestion + address300 + opt, want: 5 * time.Minute},
		"missing name":              {msg: nameError + "\x00\x00\x00\x01\x00\x00" + replyQuestion + soa120, want: 30 * time.Second},
		"SOA TTL below its minimum": {msg: nameError + "\x00\x00\x00\x01\x00\x00" + replyQuestion + soa10, want: 10 * time.Second},
		"no records of the type":    {msg: success + "\x00\x00\x00\x01\x00\x00" + replyQuestion + soa120, want: 30 * time.Second},
		"SOA beside an answer":      {msg: success + "\x00\x01\x00\x01\x00\x00" + replyQuestion + address300 + soa120, want: 30 * time.Second},
		"SOA as the answer":         {msg: success + "\x00\x01\x00\x00\x00\x00" + "\x03nas\x04home\x00\x00\x06\x00\x01" + soa120, want: 2 * time.Minute},
		"missing name without SOA":  {msg: nameError + "\x00\x01\x00\x00\x00\x00" + replyQuestion + address300, want: 0},
		"no answer without SOA":     {msg: success + "\x00\x00\x00\x00\x00\x01" + replyQuestion + address300, want: 0},
		"alias without its target":  {msg: success + "\x00\x01\x00\x00\x00\x00" + replyQuestion + alias, want: 0},
		"alias and SOA":             {msg: success + "\x00\x01\x00\x01\x00\x00" + replyQuestion + alias + soa120, want: 30 * time.Second},
		"alias and its target":      {msg: success + "\x00\x02\x00\x00\x00\x00" + replyQuestion + alias + address60, want: time.Minute},
		"question for any type":     {msg: success + "\x00\x01\x00\x00\x00\x00" + "\x03nas\x04home\x00\x00\xff\x00\x01" + address300, want: 5 * time.Minute},
		"server failure":            {msg: "\x12\x34\x81\x82\x00\x01\x00\x01\x00\x00\x00\x00" + replyQuestion + address300, want: 0},
		"truncated":                 {msg: "\x12\x34\x83\x80\x00\x01\x00\x01\x00\x00\x00\x00" + replyQuestion + address300, want: 0},
		"SOA outside the authority": {msg: nameError + "\x00\x00\x00\x00\x00\x01" + replyQuestion + soa120, want: 0},
		"no records":                {msg: success + "\x00\x00\x00\x00\x00\x00" + replyQuestion, want: 0},
		"TTL with the top bit set":  {msg: success + "\x00\x01\x00\x00\x00\x00" + replyQuestion + "\x00\x00\x01\x00\x01\x80\x00\x00\x01\x00\x00", want: 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reply, err := ParseReply([]byte(tt.msg))
			if err != nil {
				t.Fatalf("ParseReply(%x) error = %v", tt.msg, err)
			}
			if got := reply.Lifetime(); got != tt.want {
				t.Errorf("Lifetime() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReplyAged(t *testing.T) {
	const head = "\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x02" + replyQuestion
	msg := head + address300 + address60 + opt
	reply, err := ParseReply([]byte(msg))
	if err != nil {
		t.Fatalf("ParseReply() error = %v", err)
	}
	want := head +
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x22\x00\x04\xc0\xa8\x01\x0a" +
		"\x03nas\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x32\x00\x04\xc0\xa8\x01\x0b" + opt
	if got := reply.Aged(10*time.Second + 999*time.Millisecond); string(got) != want {
		t.Errorf("Aged(10.999s) = %x, want %x", got, want)
	}
	if got := reply.Aged(0); string(got) != msg {
		t.Errorf("Aged(0) after Aged(10.999s) = %x, want the original %x", got, msg)
	}
}

func TestParseReplyRejectsMalformedRecord(t *testing.T) {
	const head = "\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + replyQuestion
	tests := map[string]string{
		"no question":         "\x12\x34\x81\x80\x00\x00\x00\x00\x00\x00\x00\x00",
		"missing record":      head,
		"name cut short":      head + "\x05nas",
		"pointer cut short":   head + "\xc0",
		"reserved label type": head + "\x40" + strings.Repeat("a", 64) + "\x00" + address300[2:],
		"fields cut short":    head + address300[:11],
		"data cut short":      head + address300[:15],
		"SOA data too small":  head + "\x00\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x03abc",
	}
	for name, msg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseReply([]byte(msg)); err == nil {
				t.Errorf("ParseReply(%x) error = nil, want an error", msg)
			}
		})
	}
}

func FuzzParseReply(f *testing.F) {
	f.Add([]byte("\x12\x34\x81\x80\x00\x01\x00\x01\x00\x01\x00\x01" + replyQuestion + address300 + soa120 + opt))
	f.Add([]byte("\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + replyQuestion + "\xc0"))
	f.Fuzz(func(t *testing.T, msg []byte) {
		reply, err := ParseReply(msg)
		if err != nil {
			return
		}
		aged, err := ParseReply(reply.Aged(reply.Lifetime()))
		if err != nil {
			t.Fatalf("ParseReply(Aged()) error = %v", err)
		}
		if aged.Lifetime() > reply.Lifetime() {
			t.Errorf("Lifetime() = %v after aging, want at most %v", aged.Lifetime(), reply.Lifetime())
		}
	})
}
