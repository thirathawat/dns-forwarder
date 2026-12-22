// Package server answers DNS queries from clients.
package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
	"github.com/thirathawat/dns-forwarder/internal/resolver"
)

const (
	// udpWriteBuffer has room for replies of any size. The macOS default rejects those over 9,216 bytes.
	// It is above the stock Linux default, so it does not make that buffer smaller.
	udpWriteBuffer = 256 << 10

	// tcpTimeout limits the wait for a client to send a whole query or accept a whole reply.
	tcpTimeout = 10 * time.Second

	acceptRetryDelay = 50 * time.Millisecond
)

// Server answers DNS queries with the replies its resolver finds.
type Server struct {
	resolver resolver.Resolver
	logger   *slog.Logger
}

// New returns a server that asks r to resolve queries and reports failures to logger.
func New(r resolver.Resolver, logger *slog.Logger) *Server {
	return &Server{resolver: r, logger: logger}
}

// ServeUDP answers the queries that arrive on conn, each in its own goroutine.
// When ctx is canceled, it stops reading, finishes the pending queries and returns nil.
// It leaves conn open.
func (s *Server) ServeUDP(ctx context.Context, conn *net.UDPConn) error {
	if err := conn.SetWriteBuffer(udpWriteBuffer); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { s.stopReading(conn) })
	defer stop()
	var pending sync.WaitGroup
	defer pending.Wait()

	buf := make([]byte, dnsmsg.MaxSize)
	for {
		n, client, err := conn.ReadFrom(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		msg := bytes.Clone(buf[:n])
		pending.Go(func() {
			reply := s.reply(context.WithoutCancel(ctx), msg, resolver.UDP)
			if reply == nil {
				return
			}
			if _, err := conn.WriteTo(reply, client); err != nil {
				s.logger.Warn("send UDP reply", "error", err)
			}
		})
	}
}

// ServeTCP answers the queries on each connection that listener accepts, one at a time per connection.
// When ctx is canceled, it closes listener, finishes the pending queries and returns nil.
// It returns an error if listener is closed first, and retries after any other failure to accept.
func (s *Server) ServeTCP(ctx context.Context, listener net.Listener) error {
	var open sync.WaitGroup
	defer open.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()

	for {
		conn, err := listener.Accept()
		switch {
		case err == nil:
			open.Go(func() { s.serveConn(ctx, conn) })
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			// Running out of file descriptors passes once other connections close.
			s.logger.Warn("accept TCP connection", "error", err)
			time.Sleep(acceptRetryDelay)
		}
	}
}

// serveConn closes conn when the client is done, stays idle too long or sends something other than a query.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { s.stopReading(conn) })
	defer stop()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(tcpTimeout)); err != nil {
			return
		}
		// Setting the deadline can undo the one stopReading set, so check for shutdown after it.
		if ctx.Err() != nil {
			return
		}
		msg, err := dnsmsg.ReadMessage(conn)
		if err != nil {
			return
		}
		reply := s.reply(context.WithoutCancel(ctx), msg, resolver.TCP)
		if reply == nil {
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(tcpTimeout)); err != nil {
			return
		}
		if err := dnsmsg.WriteMessage(conn, reply); err != nil {
			s.logger.Warn("send TCP reply", "error", err)
			return
		}
	}
}

// stopReading makes pending and later reads from conn fail, and leaves writes alone.
func (s *Server) stopReading(conn interface{ SetReadDeadline(time.Time) error }) {
	if err := conn.SetReadDeadline(time.Now()); err != nil && !errors.Is(err, net.ErrClosed) {
		s.logger.Error("stop reading queries", "error", err)
	}
}

// reply returns the message to send back for msg, or nil if msg is not a query.
func (s *Server) reply(ctx context.Context, msg []byte, transport resolver.Transport) []byte {
	header, err := dnsmsg.ParseHeader(msg)
	// Answering a response could make two servers reply to each other forever.
	if err != nil || header.IsResponse() {
		return nil
	}
	if header.Opcode() != dnsmsg.OpcodeQuery {
		return header.Reply(dnsmsg.RCodeNotImplemented)
	}
	query, err := dnsmsg.ParseMessage(msg)
	if err != nil {
		return header.Reply(dnsmsg.RCodeFormatError)
	}
	// Over TCP a zone transfer can span several messages, but a resolver returns one.
	isTransfer := query.Question.Type == dnsmsg.TypeAXFR || query.Question.Type == dnsmsg.TypeIXFR
	if isTransfer && transport == resolver.TCP {
		return query.Reply(dnsmsg.RCodeNotImplemented)
	}
	reply, err := s.resolver.Resolve(ctx, query, transport)
	if err != nil {
		s.logger.Warn("resolve query", "error", err)
		return query.Reply(dnsmsg.RCodeServerFailure)
	}
	return reply
}
