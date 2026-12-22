package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

const (
	hostsTTL = time.Minute

	// maxUDPReplySize is the largest reply that every client accepts over UDP, from RFC 1035 section 4.2.1.
	maxUDPReplySize = 512
)

// Hosts is a [Resolver] that answers for the names in a hosts file and relays other queries.
type Hosts struct {
	addrs map[dnsmsg.Name][]netip.Addr
	next  Resolver
}

// NewHosts returns a resolver that answers from the contents of a hosts file and asks next about other names.
// Each line holds an IP address followed by its names. A # starts a comment.
// An invalid line fails the whole file, and the error gives its line number.
func NewHosts(contents string, next Resolver) (*Hosts, error) {
	addrs := make(map[dnsmsg.Name][]netip.Addr)
	number := 0
	for line := range strings.Lines(contents) {
		number++
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		addr, names, err := parseHost(fields[0], fields[1:])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		for _, name := range names {
			if !slices.Contains(addrs[name], addr) {
				addrs[name] = append(addrs[name], addr)
			}
		}
	}
	return &Hosts{addrs: addrs, next: next}, nil
}

// Resolve answers with the addresses the hosts file has for the name.
// For a name in the file, a question of any type gets a reply, which may hold no records.
func (h *Hosts) Resolve(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error) {
	question := query.Question
	addrs, ok := h.addrs[question.Name]
	if !ok || question.Class != dnsmsg.ClassIN {
		return h.next.Resolve(ctx, query, transport)
	}
	var matches []netip.Addr
	for _, addr := range addrs {
		if dnsmsg.AddressType(addr) == question.Type {
			matches = append(matches, addr)
		}
	}
	reply := query.AddressReply(matches, hostsTTL)
	if transport == UDP && len(reply) > maxUDPReplySize {
		return query.TruncatedReply(), nil
	}
	return reply, nil
}

func parseHost(address string, names []string) (netip.Addr, []dnsmsg.Name, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if addr.Zone() != "" {
		return netip.Addr{}, nil, fmt.Errorf("address %s has a zone, which DNS cannot carry", addr)
	}
	if len(names) == 0 {
		return netip.Addr{}, nil, errors.New("address has no name")
	}
	parsed := make([]dnsmsg.Name, 0, len(names))
	for _, s := range names {
		name, err := dnsmsg.ParseName(s)
		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("name %q: %w", s, err)
		}
		parsed = append(parsed, name)
	}
	return addr, parsed, nil
}
