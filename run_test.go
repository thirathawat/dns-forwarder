package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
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

func TestServeStopsBothTransportsWhenOneFails(t *testing.T) {
	for _, failing := range []string{"udp", "tcp"} {
		t.Run(failing, func(t *testing.T) {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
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
