package resolver

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

const (
	question = "\x03NAS\x04home\x00\x00\x01\x00\x01"
	queryMsg = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" + question + "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
	// replyBody holds an answer, an authority and an additional record after the ID.
	replyBody = "\x81\x80\x00\x01\x00\x01\x00\x01\x00\x01" + question +
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\xa8\x01\x0a" +
		"\xc0\x10\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c" +
		"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
)

func TestUpstreamRelaysMessages(t *testing.T) {
	sent := make(chan string, 1)
	addr := startUpstream(t, func(query string) []string {
		sent <- query
		return []string{query[:2] + replyBody}
	})
	upstream := NewUpstream(addr)

	ids := map[string]bool{}
	for range 4 {
		reply, err := upstream.Resolve(t.Context(), parseQuery(t, queryMsg), UDP)
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if want := queryMsg[:2] + replyBody; string(reply) != want {
			t.Errorf("Resolve() = %x, want %x", reply, want)
		}
		got := <-sent
		if got[2:] != queryMsg[2:] {
			t.Errorf("upstream received %x after the ID, want %x", got[2:], queryMsg[2:])
		}
		ids[got[:2]] = true
	}
	if len(ids) == 1 {
		t.Error("upstream received the same ID in every query, want random IDs")
	}
}

func TestUpstreamIgnoresMessagesThatDoNotAnswerTheQuery(t *testing.T) {
	addr := startUpstream(t, func(query string) []string {
		id := query[:2]
		return []string{
			"junk",
			string([]byte{query[0] ^ 1, query[1]}) + replyBody,
			id + replyBody,
		}
	})
	reply, err := NewUpstream(addr).Resolve(t.Context(), parseQuery(t, queryMsg), UDP)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if want := queryMsg[:2] + replyBody; string(reply) != want {
		t.Errorf("Resolve() = %x, want %x", reply, want)
	}
}

func TestUpstreamStopsWaitingAtItsTimeout(t *testing.T) {
	upstream := NewUpstream(startUpstream(t, func(string) []string { return nil }))
	upstream.timeout = 20 * time.Millisecond
	if _, err := upstream.Resolve(t.Context(), parseQuery(t, queryMsg), UDP); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Resolve() error = %v, want %v", err, os.ErrDeadlineExceeded)
	}
}

func TestUpstreamUsesTCP(t *testing.T) {
	addr := startTCPUpstream(t, func(query string) string { return query[:2] + replyBody })
	reply, err := NewUpstream(addr).Resolve(t.Context(), parseQuery(t, queryMsg), TCP)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if want := queryMsg[:2] + replyBody; string(reply) != want {
		t.Errorf("Resolve() = %x, want %x", reply, want)
	}
}

func TestUpstreamRejectsTCPReplyThatDoesNotAnswerTheQuery(t *testing.T) {
	addr := startTCPUpstream(t, func(query string) string { return query })
	reply, err := NewUpstream(addr).Resolve(t.Context(), parseQuery(t, queryMsg), TCP)
	if err == nil {
		t.Fatalf("Resolve() = %x, want an error", reply)
	}
	if !strings.Contains(err.Error(), addr.String()) {
		t.Errorf("Resolve() error = %q, want the upstream address %s", err, addr)
	}
}

func parseQuery(t *testing.T, msg string) dnsmsg.Message {
	t.Helper()
	query, err := dnsmsg.ParseMessage([]byte(msg))
	if err != nil {
		t.Fatalf("ParseMessage(%x) error = %v", msg, err)
	}
	return query
}

// startUpstream runs a UDP server that answers each query with the messages answer returns.
func startUpstream(t *testing.T, answer func(query string) []string) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, client, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, msg := range answer(string(buf[:n])) {
				if _, err := conn.WriteTo([]byte(msg), client); err != nil {
					t.Errorf("upstream reply: %v", err)
				}
			}
		}
	}()
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

// startTCPUpstream runs a TCP server that reads one query from each connection and sends what answer returns.
func startTCPUpstream(t *testing.T, answer func(query string) string) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			query, err := dnsmsg.ReadMessage(conn)
			if err != nil {
				t.Errorf("upstream read: %v", err)
			} else if err := dnsmsg.WriteMessage(conn, []byte(answer(string(query)))); err != nil {
				t.Errorf("upstream reply: %v", err)
			}
			conn.Close()
		}
	}()
	return netip.MustParseAddrPort(listener.Addr().String())
}
