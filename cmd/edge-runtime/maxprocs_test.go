package main

import "testing"

func TestQuotaProcs(t *testing.T) {
	for _, c := range []struct {
		fields []string
		want   int
	}{
		{[]string{"max", "100000"}, 0},
		{[]string{"200000", "100000"}, 2},
		{[]string{"150000", "100000"}, 2},
		{[]string{"50000", "100000"}, 1},
		{[]string{"-1", "100000"}, 0},
		{[]string{"garbage"}, 0},
	} {
		if got := quotaProcs(c.fields); got != c.want {
			t.Errorf("quotaProcs(%v) = %d, want %d", c.fields, got, c.want)
		}
	}
}

func TestHostProcs(t *testing.T) {
	for cpus, want := range map[int]int{0: 0, 1: 1, 2: 1, 3: 2, 4: 2, 16: 8} {
		if got := hostProcs(cpus); got != want {
			t.Errorf("hostProcs(%d) = %d, want %d", cpus, got, want)
		}
	}
}
