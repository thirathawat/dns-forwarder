package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
	"github.com/thirathawat/dns-forwarder/internal/resolver"
	"github.com/thirathawat/dns-forwarder/internal/server"
)

func TestRunServesUDPAndTCPOnTheLoggedAddress(t *testing.T) {
	// An unsupported opcode gets a reply without an upstream server.
	const (
		query = "\x00\x01\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00"
		want  = "\x00\x01\x90\x84\x00\x00\x00\x00\x00\x00\x00\x00"
	)
	addr, shutdown := startRun(t, config{listen: "127.0.0.1:0", upstream: netip.MustParseAddrPort("127.0.0.1:1")})

	tcp := dial(t, "tcp", addr)
	if err := dnsmsg.WriteMessage(tcp, []byte(query)); err != nil {
		t.Fatalf("send over TCP: %v", err)
	}
	if got, err := dnsmsg.ReadMessage(tcp); err != nil || string(got) != want {
		t.Errorf("TCP reply = %x, %v, want %x", got, err, want)
	}

	udp := dial(t, "udp", addr)
	if _, err := udp.Write([]byte(query)); err != nil {
		t.Fatalf("send over UDP: %v", err)
	}
	buf := make([]byte, 512)
	if n, err := udp.Read(buf); err != nil || string(buf[:n]) != want {
		t.Errorf("UDP reply = %x, %v, want %x", buf[:n], err, want)
	}

	if err := shutdown(); err != nil {
		t.Errorf("run() error = %v, want nil", err)
	}
}

func TestRunReportsAddressInUse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	cfg := config{listen: listener.Addr().String(), upstream: netip.MustParseAddrPort("127.0.0.1:1")}
	if err := run(t.Context(), cfg, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("run() error = nil, want an error for the address in use")
	}
}

func TestRunAnswersFromHostsFile(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte("192.168.1.10 nas\n"), 0o600); err != nil {
		t.Fatalf("write hosts file: %v", err)
	}
	addr, shutdown := startRun(t, config{listen: "127.0.0.1:0", upstream: netip.MustParseAddrPort("127.0.0.1:1"), hosts: hosts})

	conn := dial(t, "tcp", addr)
	const question = "\x03nas\x00\x00\x01\x00\x01"
	if err := dnsmsg.WriteMessage(conn, []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"+question)); err != nil {
		t.Fatalf("send: %v", err)
	}
	want := "\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question +
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\xa8\x01\x0a"
	if got, err := dnsmsg.ReadMessage(conn); err != nil || string(got) != want {
		t.Errorf("reply = %x, %v, want %x", got, err, want)
	}

	if err := shutdown(); err != nil {
		t.Errorf("run() error = %v, want nil", err)
	}
}

func TestRunCachesReplies(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	addr, shutdown := startRun(t, config{
		listen:   "127.0.0.1:0",
		upstream: netip.MustParseAddrPort(upstream.LocalAddr().String()),
	})

	const (
		question = "\x03nas\x00\x00\x01\x00\x01"
		query    = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
		reply    = "\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question +
			"\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\xa8\x01\x0a"
	)
	// The upstream server answers once, so a second reply can only come from the cache.
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		_, client, err := upstream.ReadFrom(buf)
		if err != nil {
			t.Errorf("upstream read: %v", err)
			return
		}
		if _, err := upstream.WriteTo([]byte(string(buf[:2])+reply), client); err != nil {
			t.Errorf("upstream reply: %v", err)
		}
	}()
	defer func() {
		upstream.Close()
		<-done
	}()
	conn := dial(t, "udp", addr)
	for _, id := range []string{"\x00\x01", "\x00\x02"} {
		if _, err := conn.Write([]byte(id + query)); err != nil {
			t.Fatalf("send: %v", err)
		}
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("receive: %v", err)
		}
		// The TTL can drop between the replies, so compare only the parts around it.
		got, want := string(buf[:n]), id+reply
		if len(got) != len(want) || got[:len(got)-10] != want[:len(want)-10] || got[len(got)-6:] != want[len(want)-6:] {
			t.Errorf("reply = %x, want %x with any TTL", got, want)
		}
	}
	if err := shutdown(); err != nil {
		t.Errorf("run() error = %v, want nil", err)
	}
}

func TestRunPrefersIPv4ForUnspecifiedAddress(t *testing.T) {
	conn, err := net.ListenPacket("udp", "[::]:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	_, port, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split address: %v", err)
	}
	cfg := config{listen: "[::]:" + port, upstream: netip.MustParseAddrPort("127.0.0.1:1")}
	// The port is taken, so the error names the address that run chose. A host without IPv6 needs the IPv4 one.
	want := "listen udp 0.0.0.0:" + port + ": bind: address already in use"
	if err := run(t.Context(), cfg, slog.New(slog.DiscardHandler)); err == nil || err.Error() != want {
		t.Errorf("run() error = %v, want %s", err, want)
	}
}

func TestRunReportsUnreadableHostsFile(t *testing.T) {
	cfg := config{
		listen:   "127.0.0.1:0",
		upstream: netip.MustParseAddrPort("127.0.0.1:1"),
		hosts:    filepath.Join(t.TempDir(), "missing"),
	}
	if err := run(t.Context(), cfg, slog.New(slog.DiscardHandler)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("run() error = %v, want %v", err, fs.ErrNotExist)
	}
}

func TestRunReportsInvalidHostsFile(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte("nas 192.168.1.10\n"), 0o600); err != nil {
		t.Fatalf("write hosts file: %v", err)
	}
	// A canceled context stops run at once if it serves by mistake.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cfg := config{listen: "127.0.0.1:0", upstream: netip.MustParseAddrPort("127.0.0.1:1"), hosts: hosts}
	if err := run(ctx, cfg, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("run() error = nil, want an error for the invalid line")
	}
}

func TestServeStopsBothTransportsWhenOneFails(t *testing.T) {
	for _, failing := range []string{"udp", "tcp"} {
		t.Run(failing, func(t *testing.T) {
			conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer conn.Close()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer listener.Close()
			if failing == "udp" {
				conn.Close()
			} else {
				listener.Close()
			}

			stopped := make(chan error, 1)
			go func() {
				dns := server.New(resolver.NewUpstream(netip.AddrPort{}), slog.New(slog.DiscardHandler))
				stopped <- serve(t.Context(), dns, conn, listener)
			}()
			select {
			case err := <-stopped:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("serve() error = %v, want %v", err, net.ErrClosed)
				}
			case <-time.After(5 * time.Second):
				t.Error("serve() is still running 5s after one transport failed")
			}
		})
	}
}

// logLines receives each line that a logger writes.
type logLines chan []byte

func (l logLines) Write(line []byte) (int, error) {
	l <- append([]byte(nil), line...)
	return len(line), nil
}

// startRun calls run and returns the address it logs.
// The shutdown function cancels run's context and returns its result.
func startRun(t *testing.T, cfg config) (addr string, shutdown func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	lines, stopped := make(logLines, 10), make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		stopped <- run(ctx, cfg, slog.New(slog.NewJSONHandler(lines, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	var line []byte
	select {
	case line = <-lines:
	case err := <-stopped:
		t.Fatalf("run() error = %v before it served", err)
	}
	var entry struct{ Address string }
	if err := json.Unmarshal(line, &entry); err != nil {
		t.Fatalf("parse log line %s: %v", line, err)
	}
	return entry.Address, func() error {
		cancel()
		return <-stopped
	}
}

func dial(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial(network, addr)
	if err != nil {
		t.Fatalf("dial %s: %v", network, err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	return conn
}
