// Package resolver finds replies to DNS queries.
package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

// upstreamTimeout limits the wait for each reply.
const upstreamTimeout = 2 * time.Second

// Transport is the protocol that carries a query. Its value is a network name for the net package.
type Transport string

// The transports DNS uses.
const (
	UDP Transport = "udp"
	TCP Transport = "tcp"
)

// Resolver finds the reply to a query. Implementations are safe for concurrent use.
type Resolver interface {
	// Resolve returns a complete DNS message that answers query and carries its ID.
	// The caller must not change it, because a cache can hold the same bytes.
	// Transport is the one the client used, which limits how large the reply can be.
	Resolve(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error)
}

// Upstream is a [Resolver] that relays queries to another DNS server.
type Upstream struct {
	addr    netip.AddrPort
	timeout time.Duration
}

// NewUpstream returns a resolver that asks the DNS server at addr.
func NewUpstream(addr netip.AddrPort) *Upstream {
	return &Upstream{addr: addr, timeout: upstreamTimeout}
}

// Resolve sends query over transport under a random ID and returns the reply unchanged except for its ID.
// Canceling ctx stops only the connection attempt. A fixed timeout limits the rest.
func (u *Upstream) Resolve(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error) {
	deadline := time.Now().Add(u.timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(ctx, string(transport), u.addr.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	// A random ID and source port make replies hard to forge, as RFC 5452 section 9.2 asks.
	sent := query.WithID(randomID())
	exchange := exchangeUDP
	if transport == TCP {
		exchange = exchangeTCP
	}
	reply, err := exchange(conn, sent)
	if err != nil {
		return nil, fmt.Errorf("ask upstream %s: %w", u.addr, err)
	}
	dnsmsg.SetID(reply, query.Header.ID)
	return reply, nil
}

// exchangeUDP skips messages that do not answer query, since anyone can send to a UDP port.
func exchangeUDP(conn net.Conn, query dnsmsg.Message) ([]byte, error) {
	if _, err := conn.Write(query.Bytes()); err != nil {
		return nil, err
	}
	buf := make([]byte, dnsmsg.MaxSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if query.IsAnsweredBy(buf[:n]) {
			// A cache can keep the reply for long, so let go of the large buffer.
			return bytes.Clone(buf[:n]), nil
		}
	}
}

func exchangeTCP(conn net.Conn, query dnsmsg.Message) ([]byte, error) {
	if err := dnsmsg.WriteMessage(conn, query.Bytes()); err != nil {
		return nil, err
	}
	reply, err := dnsmsg.ReadMessage(conn)
	if err != nil {
		return nil, err
	}
	if !query.IsAnsweredBy(reply) {
		return nil, errors.New("reply does not answer the query")
	}
	return reply, nil
}

func randomID() uint16 {
	var id [2]byte
	rand.Read(id[:]) // Read never returns an error.
	return binary.BigEndian.Uint16(id[:])
}
