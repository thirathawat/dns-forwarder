package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
	"github.com/thirathawat/dns-forwarder/internal/resolver"
)

const (
	question = "\x03nas\x04home\x00\x00\x01\x00\x01"
	fields   = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
	noCounts = "\x00\x00\x00\x00\x00\x00\x00\x00"
)

type resolverFunc func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error)

func (f resolverFunc) Resolve(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
	return f(ctx, query, transport)
}

// echo answers with the query's own bytes, which no built-in reply equals.
func echo(_ context.Context, query dnsmsg.Message, _ resolver.Transport) ([]byte, error) {
	return query.Bytes(), nil
}

func TestServeUDPReplies(t *testing.T) {
	failing := func(context.Context, dnsmsg.Message, resolver.Transport) ([]byte, error) {
		return nil, errors.New("unreachable")
	}
	const transfer = "\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x00\x00\xfb\x00\x01"
	tests := map[string]struct {
		resolve resolverFunc
		query   string
		want    string
	}{
		"resolved":           {resolve: echo, query: "\x00\x01" + fields, want: "\x00\x01" + fields},
		"resolver fails":     {resolve: failing, query: "\x00\x01" + fields, want: "\x00\x01\x81\x82\x00\x01\x00\x00\x00\x00\x00\x00" + question},
		"malformed question": {resolve: echo, query: "\x00\x01\x01\x00" + noCounts, want: "\x00\x01\x81\x81" + noCounts},
		// A UDP reply is always one message, so the upstream server can decide.
		"zone transfer":      {resolve: echo, query: transfer, want: transfer},
		"unsupported opcode": {resolve: echo, query: "\x00\x01\x28" + fields[1:], want: "\x00\x01\xa8\x84" + noCounts},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client, _ := startUDP(t, tt.resolve)
			send(t, client, tt.query)
			if got := receive(t, client); got != tt.want {
				t.Errorf("reply to %x = %x, want %x", tt.query, got, tt.want)
			}
		})
	}
}

func TestServeUDPTellsResolverItsTransport(t *testing.T) {
	client, _ := startUDP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
		if transport != resolver.UDP {
			t.Errorf("transport = %q, want %q", transport, resolver.UDP)
		}
		return echo(ctx, query, transport)
	})
	send(t, client, "\x00\x01"+fields)
	receive(t, client)
}

func TestServeUDPSendsLargestReply(t *testing.T) {
	// An IPv4 packet has room for 65,507 bytes after its IP and UDP headers.
	want := strings.Repeat("a", 65507)
	client, _ := startUDP(t, func(context.Context, dnsmsg.Message, resolver.Transport) ([]byte, error) {
		return []byte(want), nil
	})
	send(t, client, "\x00\x01"+fields)
	if got := receive(t, client); got != want {
		t.Errorf("reply has %d bytes, want %d", len(got), len(want))
	}
}

func TestServeUDPDropsMessagesThatAreNotQueries(t *testing.T) {
	client, _ := startUDP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
		if query.Header.IsResponse() {
			t.Errorf("resolved the response %x", query.Bytes())
		}
		return echo(ctx, query, transport)
	})
	send(t, client, "short")
	send(t, client, "\x00\x01\x81"+fields[1:])
	// The replies to dropped messages could arrive late, so check that a second query gets the second reply.
	for _, query := range []string{"\x00\x02" + fields, "\x00\x03" + fields} {
		send(t, client, query)
		if got := receive(t, client); got != query {
			t.Errorf("reply = %x, want %x", got, query)
		}
	}
}

func TestServeUDPAnswersWhileAnotherQueryWaits(t *testing.T) {
	release := make(chan struct{})
	client, _ := startUDP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
		if query.Header.ID == 1 {
			<-release
		}
		return echo(ctx, query, transport)
	})
	slow, fast := "\x00\x01"+fields, "\x00\x02"+fields
	send(t, client, slow)
	send(t, client, fast)
	if got := receive(t, client); got != fast {
		t.Errorf("first reply = %x, want %x", got, fast)
	}
	close(release)
	if got := receive(t, client); got != slow {
		t.Errorf("second reply = %x, want %x", got, slow)
	}
}

func TestServeUDPFinishesPendingQueriesOnShutdown(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	client, shutdown := startUDP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
		close(started)
		<-release
		if err := ctx.Err(); err != nil {
			t.Errorf("resolver context error = %v, want nil during shutdown", err)
		}
		return echo(ctx, query, transport)
	})
	query := "\x00\x01" + fields
	send(t, client, query)
	<-started
	stopped := shutdown()
	select {
	case err := <-stopped:
		t.Fatalf("ServeUDP() = %v before the pending query was answered", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if got := receive(t, client); got != query {
		t.Errorf("reply = %x, want %x", got, query)
	}
	if err := <-stopped; err != nil {
		t.Errorf("ServeUDP() error = %v, want nil", err)
	}
}

func TestServeUDPReportsReadError(t *testing.T) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now()); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	err = New(resolverFunc(echo), slog.New(slog.DiscardHandler)).ServeUDP(t.Context(), conn)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ServeUDP() error = %v, want %v", err, os.ErrDeadlineExceeded)
	}
}

// startUDP serves resolve on a loopback port and returns a client connected to it.
// The shutdown function cancels the server's context and returns the channel that gets ServeUDP's result.
func startUDP(t *testing.T, resolve resolverFunc) (client net.Conn, shutdown func() <-chan error) {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	client, err = net.Dial("udp", conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		stopped <- New(resolve, slog.New(slog.DiscardHandler)).ServeUDP(ctx, conn)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if err := errors.Join(client.Close(), conn.Close()); err != nil {
			t.Errorf("close connections: %v", err)
		}
	})
	return client, func() <-chan error {
		cancel()
		return stopped
	}
}

func send(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("send %x: %v", msg, err)
	}
}

func receive(t *testing.T, conn net.Conn) string {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	return string(buf[:n])
}
