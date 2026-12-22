package resolver

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

const hostsFile = `
# Home network
192.168.1.10  nas.home NAS   # storage
fd00::10      nas.home
192.168.1.11	nas.home.
192.168.1.10  nas.home NAS
`

// relayed is the reply that marks a query the hosts file did not answer.
const relayed = "relayed"

func relay(context.Context, dnsmsg.Message, Transport) ([]byte, error) {
	return []byte(relayed), nil
}

func hostsQuery(name, recordType string) string {
	return "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + recordType
}

func TestHostsResolve(t *testing.T) {
	const (
		a, aaaa, mx = "\x00\x01\x00\x01", "\x00\x1c\x00\x01", "\x00\x0f\x00\x01"
		nasHome     = "\x03NAS\x04home\x00"
		nas         = "\x03nas\x00"
		// Each record points to the name in the question and lives for 60 seconds.
		aRecord    = "\xc0\x0c" + a + "\x00\x00\x00\x3c\x00\x04"
		aaaaRecord = "\xc0\x0c" + aaaa + "\x00\x00\x00\x3c\x00\x10"
		noRecords  = "\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
		oneRecord  = "\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
		twoRecords = "\x12\x34\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00"
	)
	hosts, err := NewHosts(hostsFile, resolverFunc(relay))
	if err != nil {
		t.Fatalf("NewHosts() error = %v", err)
	}
	tests := map[string]struct{ query, want string }{
		"IPv4 addresses": {
			query: hostsQuery(nasHome, a),
			want:  twoRecords + nasHome + a + aRecord + "\xc0\xa8\x01\x0a" + aRecord + "\xc0\xa8\x01\x0b",
		},
		"IPv6 address": {
			query: hostsQuery(nasHome, aaaa),
			want:  oneRecord + nasHome + aaaa + aaaaRecord + "\xfd" + strings.Repeat("\x00", 14) + "\x10",
		},
		"second name on a line":           {query: hostsQuery(nas, a), want: oneRecord + nas + a + aRecord + "\xc0\xa8\x01\x0a"},
		"known name without IPv6 address": {query: hostsQuery(nas, aaaa), want: noRecords + nas + aaaa},
		"known name with another type":    {query: hostsQuery(nas, mx), want: noRecords + nas + mx},
		"known name in another class":     {query: hostsQuery(nas, "\x00\x01\x00\x03"), want: relayed},
		"unknown name":                    {query: hostsQuery("\x04home\x00", a), want: relayed},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := hosts.Resolve(t.Context(), parseQuery(t, tt.query), UDP)
			if err != nil {
				t.Fatalf("Resolve() error = %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("Resolve() = %x, want %x", got, tt.want)
			}
		})
	}
}

func TestHostsTruncatesReplyOver512BytesOnlyOverUDP(t *testing.T) {
	const question = "\x03nas\x00\x00\x01\x00\x01"
	// The header and question take 21 bytes and each address takes 16, so 30 addresses fit.
	resolve := func(t *testing.T, addresses int, transport Transport) string {
		t.Helper()
		var file strings.Builder
		for i := range addresses {
			fmt.Fprintf(&file, "192.0.2.%d nas\n", i)
		}
		hosts, err := NewHosts(file.String(), resolverFunc(relay))
		if err != nil {
			t.Fatalf("NewHosts() error = %v", err)
		}
		reply, err := hosts.Resolve(t.Context(), parseQuery(t, hostsQuery("\x03nas\x00", "\x00\x01\x00\x01")), transport)
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		return string(reply)
	}
	if got, want := len(resolve(t, 30, UDP)), 21+30*16; got != want {
		t.Errorf("UDP reply with 30 addresses has %d bytes, want %d", got, want)
	}
	if got, want := resolve(t, 31, UDP), "\x12\x34\x83\x80\x00\x01\x00\x00\x00\x00\x00\x00"+question; got != want {
		t.Errorf("UDP reply with 31 addresses = %x, want %x", got, want)
	}
	if got, want := len(resolve(t, 31, TCP)), 21+31*16; got != want {
		t.Errorf("TCP reply with 31 addresses has %d bytes, want %d", got, want)
	}
}

func TestNewHostsAcceptsLongLine(t *testing.T) {
	line := "192.168.1.10 nas #" + strings.Repeat("a", 70_000)
	if _, err := NewHosts(line, resolverFunc(relay)); err != nil {
		t.Errorf("NewHosts(line with %d bytes) error = %v", len(line), err)
	}
}

func TestNewHostsRejectsInvalidLine(t *testing.T) {
	tests := map[string]string{
		"invalid address": "nas 192.168.1.10",
		"address zone":    "fe80::1%en0 nas",
		"no name":         "192.168.1.10 # nas",
		"invalid name":    "192.168.1.10 nas..home",
	}
	for name, line := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := NewHosts("# Network\n\n192.168.1.1 router\n"+line+"\n", resolverFunc(relay))
			if err == nil {
				t.Fatalf("NewHosts(%q) error = nil, want an error", line)
			}
			if !strings.Contains(err.Error(), "line 4") {
				t.Errorf("NewHosts(%q) error = %q, want the line number", line, err)
			}
		})
	}
}

type resolverFunc func(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error)

func (f resolverFunc) Resolve(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error) {
	return f(ctx, query, transport)
}
