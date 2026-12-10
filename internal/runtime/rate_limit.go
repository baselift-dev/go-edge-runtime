package runtime

import (
	"context"
	"regexp"
	"sync"
	"time"
)

type RateBudget struct {
	Local  uint32 `json:"local"`
	Global uint32 `json:"global"`
}
type RateRule struct {
	Matches string     `json:"matches"`
	TTL     uint64     `json:"ttl"`
	Budget  RateBudget `json:"budget"`
}
type RateLimitOptions struct {
	Key   string     `json:"key"`
	Rules []RateRule `json:"rules"`
}
type compiledRateRule struct {
	match  *regexp.Regexp
	ttl    uint64
	budget RateBudget
}
type rateEntry struct {
	count   uint32
	expires time.Time
}
type rateTable struct {
	mu      sync.Mutex
	entries map[string]rateEntry
}

// Expired keys must be reclaimed even when no further outbound requests arrive.
func (t *rateTable) sweep(ctx context.Context, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				t.mu.Lock()
				for key, entry := range t.entries {
					if !now.Before(entry.expires) {
						delete(t.entries, key)
					}
				}
				t.mu.Unlock()
			}
		}
	}()
	return done
}

func compileRules(opts *RateLimitOptions) ([]compiledRateRule, error) {
	if opts == nil {
		return nil, nil
	}
	rules := make([]compiledRateRule, 0, len(opts.Rules))
	for _, rule := range opts.Rules {
		r, err := regexp.Compile(rule.Matches)
		if err != nil {
			return nil, err
		}
		rules = append(rules, compiledRateRule{r, rule.TTL, rule.Budget})
	}
	return rules, nil
}

func (t *rateTable) check(rules []compiledRateRule, key, url, trace string) (bool, uint64) {
	var matched *compiledRateRule
	for i := range rules {
		if rules[i].match.MatchString(url) {
			matched = &rules[i]
			break
		}
	}
	if matched == nil {
		return true, 0
	}
	budget := matched.budget.Global
	if trace != "" {
		key = trace
		budget = matched.budget.Local
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.entries == nil {
		t.entries = make(map[string]rateEntry)
	}
	entry, ok := t.entries[key]
	if !ok || !now.Before(entry.expires) {
		entry = rateEntry{expires: afterSeconds(now, matched.ttl)}
	}
	if entry.count >= budget {
		left := entry.expires.Sub(now).Milliseconds()
		if left < 0 {
			left = 0
		}
		// The native op reserves MaxUint32 for admission and caps denials
		// below it before exposing retryAfterMs to JavaScript.
		if left > 1<<32-2 {
			left = 1<<32 - 2
		}
		return false, uint64(left)
	}
	entry.count++
	t.entries[key] = entry
	return true, 0
}
