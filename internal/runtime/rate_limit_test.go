package runtime

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpiredRateKeysReclaimedWithoutNewRequests(t *testing.T) {
	table := rateTable{entries: map[string]rateEntry{
		"expired": {count: 3, expires: time.Now().Add(-time.Second)},
		"live":    {count: 7, expires: time.Now().Add(time.Minute)},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := table.sweep(ctx, 10*time.Millisecond)
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(time.Second)
	for {
		table.mu.Lock()
		_, expired := table.entries["expired"]
		live := table.entries["live"]
		table.mu.Unlock()
		if live.count != 7 {
			t.Fatal("live rate budget was reset")
		}
		if !expired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired rate key retained without requests")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSharedRateLimitConcurrency(t *testing.T) {
	rules, e := compileRules(&RateLimitOptions{Rules: []RateRule{{Matches: "/api", TTL: 60, Budget: RateBudget{Local: 3, Global: 7}}}})
	if e != nil {
		t.Fatal(e)
	}
	var table rateTable
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _ := table.check(rules, "function", "https://host/api", "")
			if ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 7 {
		t.Fatalf("global budget admitted %d", allowed.Load())
	}
	for _, trace := range []string{"one", "two"} {
		for i := 0; i < 4; i++ {
			ok, _ := table.check(rules, "function", "https://host/api", trace)
			if ok != (i < 3) {
				t.Fatalf("trace %s request %d: %v", trace, i, ok)
			}
		}
	}
	if ok, _ := table.check(rules, "function", "https://host/not-limited", ""); !ok {
		t.Fatal("nonmatching URL was limited")
	}
	table.mu.Lock()
	table.entries["function"] = rateEntry{count: 7, expires: time.Now().Add(-time.Second)}
	table.mu.Unlock()
	if ok, _ := table.check(rules, "function", "https://host/api", ""); !ok {
		t.Fatal("expired budget not reset")
	}
}

func TestLongRateWindowRetainsBudget(t *testing.T) {
	for _, seconds := range []uint64{9223372037, 9007199254740993, ^uint64(0)} {
		rules, err := compileRules(&RateLimitOptions{Rules: []RateRule{{Matches: ".*", TTL: seconds, Budget: RateBudget{Global: 1}}}})
		if err != nil {
			t.Fatal(err)
		}
		var table rateTable
		if allowed, _ := table.check(rules, "function", "https://host/api", ""); !allowed {
			t.Fatal("first request denied")
		}
		if allowed, retry := table.check(rules, "function", "https://host/api", ""); allowed || retry != 1<<32-2 {
			t.Fatalf("ttl %d: second request allowed=%v retry=%d", seconds, allowed, retry)
		}
	}
	start := time.Now()
	deadline := afterSeconds(start, 9223372037)
	if deadline.Unix()-start.Unix() != 9223372037 || deadline.Nanosecond() != start.Nanosecond() {
		t.Fatalf("long window shortened: %v -> %v", start, deadline)
	}
}
