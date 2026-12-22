package resolver

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

// Cache is a [Resolver] that remembers the replies of another resolver until their TTLs run out.
// When it is full, it forgets the reply that has gone unused the longest.
type Cache struct {
	next     Resolver
	capacity int

	mu      sync.Mutex
	entries map[cacheKey]*list.Element
	// recent holds *cacheEntry values, most recently used first.
	recent *list.List
}

// cacheKey holds everything in a query that can change its reply.
type cacheKey struct {
	transport Transport
	// query is the whole message with a zero ID, so its flags and EDNS options count too.
	query string
}

type cacheEntry struct {
	key    cacheKey
	reply  dnsmsg.Reply
	stored time.Time
	// storedWall is stored without its monotonic reading, which stops while the machine sleeps.
	storedWall time.Time
}

// NewCache returns a cache that holds up to capacity replies from next. Capacity must be positive.
func NewCache(next Resolver, capacity int) *Cache {
	return &Cache{
		next:     next,
		capacity: capacity,
		entries:  make(map[cacheKey]*list.Element),
		recent:   list.New(),
	}
}

// Resolve returns a stored reply with its TTLs reduced by the time since it was stored,
// or asks the next resolver.
func (c *Cache) Resolve(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error) {
	key := cacheKey{transport: transport, query: string(query.WithID(0).Bytes())}
	if msg, ok := c.load(key); ok {
		dnsmsg.SetID(msg, query.Header.ID)
		return msg, nil
	}
	msg, err := c.next.Resolve(ctx, query, transport)
	if err != nil {
		return nil, err
	}
	// A reply that cannot be parsed is still relayed, because the client may understand it.
	if reply, err := dnsmsg.ParseReply(msg); err == nil && reply.Lifetime() > 0 {
		c.store(key, reply)
	}
	return msg, nil
}

func (c *Cache) load(key cacheKey) (msg []byte, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	entry := element.Value.(*cacheEntry)
	age := max(time.Since(entry.stored), time.Since(entry.storedWall))
	if age >= entry.reply.Lifetime() {
		return nil, false
	}
	c.recent.MoveToFront(element)
	return entry.reply.Aged(age), true
}

func (c *Cache) store(key cacheKey, reply dnsmsg.Reply) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Two clients can ask the same question before the first reply arrives.
	if element, ok := c.entries[key]; ok {
		c.remove(element)
	}
	if c.recent.Len() >= c.capacity {
		c.remove(c.recent.Back())
	}
	now := time.Now()
	c.entries[key] = c.recent.PushFront(&cacheEntry{key: key, reply: reply, stored: now, storedWall: now.Round(0)})
}

func (c *Cache) remove(element *list.Element) {
	c.recent.Remove(element)
	delete(c.entries, element.Value.(*cacheEntry).key)
}
