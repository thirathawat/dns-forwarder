// Package resolver finds replies to DNS queries.
package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

// upstreamTimeout limits the wait for each reply.
const upstreamTimeout = 2 * time.Second

// Resolver finds the reply to a query. Implementations are safe for concurrent use.
type Resolver interface {
	// Resolve returns a complete DNS message that answers query and carries its ID.
	Resolve(ctx context.Context, query dnsmsg.Message) ([]byte, error)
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

// Resolve sends query under a random ID and returns the reply unchanged except for its ID.
func (u *Upstream) Resolve(ctx context.Context, query dnsmsg.Message) ([]byte, error) {
	deadline := time.Now().Add(u.timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(ctx, "udp", u.addr.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	// A random ID and source port make replies hard to forge, as RFC 5452 section 9.2 asks.
	sent := query.WithID(randomID())
	if _, err := conn.Write(sent.Bytes()); err != nil {
		return nil, err
	}
	reply, err := readAnswer(conn, sent)
	if err != nil {
		return nil, err
	}
	dnsmsg.SetID(reply, query.Header.ID)
	return reply, nil
}

// readAnswer skips messages that do not answer query, since anyone can send to a UDP port.
func readAnswer(conn net.Conn, query dnsmsg.Message) ([]byte, error) {
	buf := make([]byte, dnsmsg.MaxSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if query.IsAnsweredBy(buf[:n]) {
			return buf[:n], nil
		}
	}
}

func randomID() uint16 {
	var id [2]byte
	rand.Read(id[:]) // Read never returns an error.
	return binary.BigEndian.Uint16(id[:])
}
