package main

import "testing"

func TestTuneGCRespectsEnvironment(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{}, true},
		{map[string]string{"GOGC": "100"}, false},
		{map[string]string{"GOMEMLIMIT": "1GiB"}, false},
	} {
		percent, limit := -2, int64(-2)
		tuneGC(func(name string) (string, bool) { v, ok := c.env[name]; return v, ok },
			func(p int) int { percent = p; return 100 },
			func(l int64) int64 { limit = l; return 0 })
		if applied := percent == hostGCPercent && limit == hostMemoryLimit; applied != c.want ||
			(!c.want && (percent != -2 || limit != -2)) {
			t.Errorf("env %v: percent %d limit %d", c.env, percent, limit)
		}
	}
}
