package resolver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/thirathawat/dns-forwarder/internal/dnsmsg"
)

const plainQuestion = "\x03nas\x00\x00\x01\x00\x01"

// addressReply returns the message after the ID that answers plainQuestion for ttl seconds.
func addressReply(flags string, ttl byte) string {
	return flags + "\x00\x01\x00\x01\x00\x00\x00\x00" + plainQuestion +
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00" + string([]byte{ttl}) + "\x00\x04\xc0\xa8\x01\x0a"
}

// countingResolver returns the same reply to every query and counts the queries.
type countingResolver struct {
	reply string
	err   error
	count int
}

func (r *countingResolver) Resolve(_ context.Context, query dnsmsg.Message, _ Transport) ([]byte, error) {
	r.count++
	if r.err != nil {
		return nil, r.err
	}
	return append(query.Bytes()[:2:2], r.reply...), nil
}

func plainQuery(id, flags string) string {
	return id + flags + "\x00\x01\x00\x00\x00\x00\x00\x00" + plainQuestion
}

func TestCacheReusesReplyUntilItExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		next := &countingResolver{reply: addressReply("\x81\x80", 60)}
		cache := NewCache(next, 10)
		steps := []struct {
			wait      time.Duration
			id        string
			wantTTL   byte
			wantCount int
		}{
			{wait: 0, id: "\x00\x01", wantTTL: 60, wantCount: 1},
			{wait: 0, id: "\x00\x02", wantTTL: 60, wantCount: 1},
			{wait: 59 * time.Second, id: "\x00\x03", wantTTL: 1, wantCount: 1},
			{wait: time.Second, id: "\x00\x04", wantTTL: 60, wantCount: 2},
		}
		for i, step := range steps {
			time.Sleep(step.wait)
			got, err := cache.Resolve(t.Context(), parseQuery(t, plainQuery(step.id, "\x01\x00")), UDP)
			if err != nil {
				t.Fatalf("step %d: Resolve() error = %v", i, err)
			}
			if want := step.id + addressReply("\x81\x80", step.wantTTL); string(got) != want {
				t.Errorf("step %d: Resolve() = %x, want %x", i, got, want)
			}
			if next.count != step.wantCount {
				t.Errorf("step %d: next resolver got %d queries, want %d", i, next.count, step.wantCount)
			}
		}
	})
}

func TestCacheAsksAgainWhenReplyMustNotBeStored(t *testing.T) {
	tests := map[string]*countingResolver{
		"server failure": {reply: addressReply("\x81\x82", 60)},
		"refused":        {reply: addressReply("\x81\x85", 60)},
		"truncated":      {reply: addressReply("\x83\x80", 60)},
		"zero TTL":       {reply: addressReply("\x81\x80", 0)},
		"malformed":      {reply: addressReply("\x81\x80", 60)[:30]},
		"error":          {err: errors.New("unreachable")},
	}
	for name, next := range tests {
		t.Run(name, func(t *testing.T) {
			cache := NewCache(next, 10)
			for range 2 {
				got, err := cache.Resolve(t.Context(), parseQuery(t, plainQuery("\x00\x01", "\x01\x00")), UDP)
				if !errors.Is(err, next.err) {
					t.Errorf("Resolve() error = %v, want %v", err, next.err)
				}
				if want := "\x00\x01" + next.reply; next.err == nil && string(got) != want {
					t.Errorf("Resolve() = %x, want %x", got, want)
				}
			}
			if next.count != 2 {
				t.Errorf("next resolver got %d queries, want 2", next.count)
			}
		})
	}
}

func TestCacheStoresMissingName(t *testing.T) {
	next := &countingResolver{reply: "\x81\x83\x00\x01\x00\x00\x00\x01\x00\x00" + plainQuestion +
		"\x00\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x16\x00\x00" +
		"\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x3c"}
	cache := NewCache(next, 10)
	for range 2 {
		if _, err := cache.Resolve(t.Context(), parseQuery(t, plainQuery("\x00\x01", "\x01\x00")), UDP); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
	}
	if next.count != 1 {
		t.Errorf("next resolver got %d queries, want 1", next.count)
	}
}

func TestCacheSeparatesQueriesThatCanGetDifferentReplies(t *testing.T) {
	next := &countingResolver{reply: addressReply("\x81\x80", 60)}
	cache := NewCache(next, 10)
	plain := plainQuery("\x00\x01", "\x01\x00")
	queries := []struct {
		msg       string
		transport Transport
	}{
		{msg: plain, transport: UDP},
		{msg: plain, transport: TCP},
		{msg: plainQuery("\x00\x01", "\x01\x10"), transport: UDP},
		{msg: strings.Replace(plain, "nas", "NAS", 1), transport: UDP},
		{msg: plain + "\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00", transport: UDP},
	}
	for i, q := range queries {
		if _, err := cache.Resolve(t.Context(), parseQuery(t, q.msg), q.transport); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if next.count != i+1 {
			t.Errorf("next resolver got %d queries after query %d, want %d", next.count, i+1, i+1)
		}
	}
}

func TestCacheForgetsLeastRecentlyUsedReply(t *testing.T) {
	next := &countingResolver{reply: addressReply("\x81\x80", 60)}
	cache := NewCache(next, 2)
	// The flags stand in for different questions.
	first, second, third := "\x01\x00", "\x01\x10", "\x00\x00"
	steps := []struct {
		flags     string
		wantCount int
	}{{first, 1}, {second, 2}, {first, 2}, {third, 3}, {first, 3}, {second, 4}}
	for i, step := range steps {
		if _, err := cache.Resolve(t.Context(), parseQuery(t, plainQuery("\x00\x01", step.flags)), UDP); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if next.count != step.wantCount {
			t.Errorf("step %d: next resolver got %d queries, want %d", i, next.count, step.wantCount)
		}
	}
}

func TestCacheCountsTimeAsleep(t *testing.T) {
	next := &countingResolver{reply: addressReply("\x81\x80", 60)}
	cache := NewCache(next, 10)
	query := parseQuery(t, plainQuery("\x00\x01", "\x01\x00"))
	if _, err := cache.Resolve(t.Context(), query, UDP); err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	// While a machine sleeps, only its wall clock moves.
	entry := cache.recent.Front().Value.(*cacheEntry)
	entry.storedWall = entry.storedWall.Add(-time.Hour)
	if _, err := cache.Resolve(t.Context(), query, UDP); err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if next.count != 2 {
		t.Errorf("next resolver got %d queries, want 2", next.count)
	}
}

func TestCacheIgnoresWallClockSetBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewCache(&countingResolver{reply: addressReply("\x81\x80", 60)}, 10)
		query := parseQuery(t, plainQuery("\x00\x01", "\x01\x00"))
		if _, err := cache.Resolve(t.Context(), query, UDP); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		entry := cache.recent.Front().Value.(*cacheEntry)
		entry.storedWall = entry.storedWall.Add(time.Hour)
		got, err := cache.Resolve(t.Context(), query, UDP)
		if want := "\x00\x01" + addressReply("\x81\x80", 60); err != nil || string(got) != want {
			t.Errorf("Resolve() = %x, %v, want %x", got, err, want)
		}
	})
}

func TestCacheKeepsOneReplyForOverlappingQueries(t *testing.T) {
	first := parseQuery(t, plainQuery("\x00\x01", "\x01\x00"))
	second := parseQuery(t, plainQuery("\x00\x01", "\x01\x10"))
	count := 0
	var cache *Cache
	cache = NewCache(resolverFunc(func(ctx context.Context, query dnsmsg.Message, transport Transport) ([]byte, error) {
		count++
		if count == 1 {
			// The same question arrives and is answered before this reply does.
			if _, err := cache.Resolve(ctx, query, transport); err != nil {
				t.Errorf("overlapping Resolve() error = %v", err)
			}
		}
		return append(query.Bytes()[:2:2], addressReply("\x81\x80", 60)...), nil
	}), 2)
	for _, query := range []dnsmsg.Message{first, second, first} {
		if _, err := cache.Resolve(t.Context(), query, UDP); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
	}
	if count != 3 {
		t.Errorf("next resolver got %d queries, want 3", count)
	}
}

func TestCacheIsSafeForConcurrentUse(t *testing.T) {
	synctest.Test(t, testCacheConcurrentUse)
}

func testCacheConcurrentUse(t *testing.T) {
	cache := NewCache(resolverFunc(func(_ context.Context, query dnsmsg.Message, _ Transport) ([]byte, error) {
		return append(query.Bytes()[:2:2], addressReply("\x81\x80", 60)...), nil
	}), 2)
	queries := make([]dnsmsg.Message, 100)
	for i := range queries {
		queries[i] = parseQuery(t, plainQuery(string([]byte{0, byte(i)}), fmt.Sprintf("%c\x00", i%4)))
	}
	var wg sync.WaitGroup
	for _, query := range queries {
		wg.Go(func() {
			got, err := cache.Resolve(t.Context(), query, UDP)
			if want := string(query.Bytes()[:2]) + addressReply("\x81\x80", 60); err != nil || string(got) != want {
				t.Errorf("Resolve() = %x, %v, want %x", got, err, want)
			}
		})
	}
	wg.Wait()
}
