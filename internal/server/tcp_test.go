package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
	"github.com/thirathawat/dns-forwarder/internal/resolver"
)

func TestServeTCPAnswersSeveralQueriesOnOneConnection(t *testing.T) {
	client, _ := startTCP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
		if transport != resolver.TCP {
			t.Errorf("transport = %q, want %q", transport, resolver.TCP)
		}
		return echo(ctx, query, transport)
	})
	for _, query := range []string{"\x00\x01" + fields, "\x00\x02" + fields} {
		if got := exchangeTCP(t, client, query); got != query {
			t.Errorf("reply = %x, want %x", got, query)
		}
	}
}

func TestServeTCPRefusesZoneTransfers(t *testing.T) {
	client, _ := startTCP(t, echo)
	for name, recordType := range map[string]string{"AXFR": "\x00\xfc", "IXFR": "\x00\xfb"} {
		const head = "\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x00"
		want := "\x00\x01\x80\x84" + head[4:] + recordType + "\x00\x01"
		if got := exchangeTCP(t, client, head+recordType+"\x00\x01"); got != want {
			t.Errorf("reply to %s = %x, want %x", name, got, want)
		}
	}
}

func TestServeTCPClosesConnectionAfterMessageThatIsNotAQuery(t *testing.T) {
	client, _ := startTCP(t, echo)
	if err := dnsmsg.WriteMessage(client, []byte("\x00\x01\x81"+fields[1:])); err != nil {
		t.Fatalf("send: %v", err)
	}
	if msg, err := dnsmsg.ReadMessage(client); !errors.Is(err, io.EOF) {
		t.Errorf("read = %x, %v, want %v", msg, err, io.EOF)
	}
}

func TestServeTCPShutdown(t *testing.T) {
	t.Run("closes idle connections", func(t *testing.T) {
		client, shutdown := startTCP(t, echo)
		exchangeTCP(t, client, "\x00\x01"+fields)
		stopped := shutdown()
		// The client gives up waiting long before the idle timeout.
		if msg, err := dnsmsg.ReadMessage(client); !errors.Is(err, io.EOF) {
			t.Errorf("read = %x, %v, want %v", msg, err, io.EOF)
		}
		if err := <-stopped; err != nil {
			t.Errorf("ServeTCP() error = %v, want nil", err)
		}
	})
	t.Run("finishes the pending query", func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		client, shutdown := startTCP(t, func(ctx context.Context, query dnsmsg.Message, transport resolver.Transport) ([]byte, error) {
			close(started)
			<-release
			if err := ctx.Err(); err != nil {
				t.Errorf("resolver context error = %v, want nil during shutdown", err)
			}
			return echo(ctx, query, transport)
		})
		query := "\x00\x01" + fields
		if err := dnsmsg.WriteMessage(client, []byte(query)); err != nil {
			t.Fatalf("send: %v", err)
		}
		<-started
		stopped := shutdown()
		select {
		case err := <-stopped:
			t.Fatalf("ServeTCP() = %v before the pending query was answered", err)
		case <-time.After(20 * time.Millisecond):
		}
		close(release)
		if got, err := dnsmsg.ReadMessage(client); err != nil || string(got) != query {
			t.Errorf("reply = %x, %v, want %x", got, err, query)
		}
		if msg, err := dnsmsg.ReadMessage(client); !errors.Is(err, io.EOF) {
			t.Errorf("read after the reply = %x, %v, want %v", msg, err, io.EOF)
		}
		if err := <-stopped; err != nil {
			t.Errorf("ServeTCP() error = %v, want nil", err)
		}
	})
}

func TestServeConnClosesIdleConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, conn := net.Pipe()
		defer client.Close()
		start := time.Now()
		go New(resolverFunc(echo), slog.New(slog.DiscardHandler)).serveConn(t.Context(), conn)
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("read error = %v, want %v", err, io.EOF)
		}
		if got := time.Since(start); got != 10*time.Second {
			t.Errorf("connection closed after %v, want 10s", got)
		}
	})
}

func TestStopReadingIgnoresClosedConnection(t *testing.T) {
	listener := listenTCP(t)
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
	var log strings.Builder
	New(resolverFunc(echo), slog.New(slog.NewTextHandler(&log, nil))).stopReading(conn)
	if log.Len() > 0 {
		t.Errorf("stopReading(closed connection) logged %q, want nothing", log.String())
	}
}

// flakyListener fails once before it accepts connections.
type flakyListener struct {
	net.Listener

	hasFailed bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if !l.hasFailed {
		l.hasFailed = true
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestServeTCPKeepsAcceptingAfterAnError(t *testing.T) {
	client, _ := startTCPOn(t, &flakyListener{Listener: listenTCP(t)}, echo)
	query := "\x00\x01" + fields
	if got := exchangeTCP(t, client, query); got != query {
		t.Errorf("reply = %x, want %x", got, query)
	}
}

func TestServeTCPReportsClosedListener(t *testing.T) {
	listener := listenTCP(t)
	listener.Close()
	if err := New(resolverFunc(echo), slog.New(slog.DiscardHandler)).ServeTCP(t.Context(), listener); err == nil {
		t.Error("ServeTCP(closed listener) error = nil, want an error")
	}
}

func listenTCP(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return listener
}

func startTCP(t *testing.T, resolve resolverFunc) (client net.Conn, shutdown func() <-chan error) {
	t.Helper()
	return startTCPOn(t, listenTCP(t), resolve)
}

// startTCPOn serves resolve on listener and returns a client connected to it.
// The shutdown function cancels the server's context and returns the channel that gets ServeTCP's result.
func startTCPOn(t *testing.T, listener net.Listener, resolve resolverFunc) (client net.Conn, shutdown func() <-chan error) {
	t.Helper()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		stopped <- New(resolve, slog.New(slog.DiscardHandler)).ServeTCP(ctx, listener)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		client.Close()
	})
	return client, func() <-chan error {
		cancel()
		return stopped
	}
}

func exchangeTCP(t *testing.T, conn net.Conn, query string) string {
	t.Helper()
	if err := dnsmsg.WriteMessage(conn, []byte(query)); err != nil {
		t.Fatalf("send %x: %v", query, err)
	}
	reply, err := dnsmsg.ReadMessage(conn)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	return string(reply)
}
