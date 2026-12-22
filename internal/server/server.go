// Package server answers DNS queries from clients.
package server

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
	"github.com/thirathawat/dns-forwarder/internal/resolver"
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
func (s *Server) ServeUDP(ctx context.Context, conn net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() {
		if err := conn.SetReadDeadline(time.Now()); err != nil {
			s.logger.Error("stop reading UDP queries", "error", err)
		}
	})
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
			reply := s.reply(context.WithoutCancel(ctx), msg)
			if reply == nil {
				return
			}
			if _, err := conn.WriteTo(reply, client); err != nil {
				s.logger.Warn("send UDP reply", "error", err)
			}
		})
	}
}

// reply returns the message to send back for msg, or nil if msg is not a query.
func (s *Server) reply(ctx context.Context, msg []byte) []byte {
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
	reply, err := s.resolver.Resolve(ctx, query)
	if err != nil {
		s.logger.Warn("resolve query", "error", err)
		return query.Reply(dnsmsg.RCodeServerFailure)
	}
	return reply
}
