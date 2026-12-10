package s3fs

import (
	"math"
	"testing"
	"time"
)

func TestRetryBackoffPreservesLongDeadlines(t *testing.T) {
	for _, seconds := range []uint64{9223372037, ^uint64(0)} {
		duration := secondsDuration(seconds)
		if duration != time.Duration(math.MaxInt64) {
			t.Fatalf("seconds %d wrapped to %v", seconds, duration)
		}
		for _, attempt := range []int{1, 2, 64} {
			if got := backoffDuration(duration, duration, 1, attempt); got != duration {
				t.Fatalf("attempt %d: %v", attempt, got)
			}
		}
		if got := backoffDuration(duration, duration, .5, 1); got <= 0 || got >= duration {
			t.Fatalf("randomized long delay: %v", got)
		}
	}
	for attempt, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 20 * time.Second} {
		if got := backoffDuration(time.Second, 20*time.Second, 1, attempt+1); got != want {
			t.Fatalf("normal attempt %d: %v != %v", attempt+1, got, want)
		}
	}
	if got := backoffDuration(0, 0, 1, 1); got != 0 {
		t.Fatalf("zero delay: %v", got)
	}
}
