package main

import (
	"os"
	"runtime/debug"
)

// The host allocates for every request (HTTP parsing, frames, headers) but
// keeps a live heap of a few MiB, so the default GOGC=100 starts a collection
// after every few MiB allocated. With one P in a 2-CPU container, mark assists
// and the background mark worker then delay the requests in flight. GOGC=400
// cut hello p95 at concurrency 16 from 4.1 to 3.8 ms; the host's RSS rose from
// 25 to 36 MiB, and its peak with 64 KiB bodies at concurrency 8 from 29 to
// 46 MiB. The soft limit stops a temporarily larger live heap, such as a large
// eszip create, from growing five-fold before the next collection.
const (
	hostGCPercent   = 400
	hostMemoryLimit = 256 << 20
)

func init() {
	tuneGC(os.LookupEnv, debug.SetGCPercent, debug.SetMemoryLimit)
}

// tuneGC applies the host defaults only when neither GOGC nor GOMEMLIMIT is
// set, so either variable keeps the Go runtime's own behavior.
func tuneGC(lookup func(string) (string, bool), setPercent func(int) int, setLimit func(int64) int64) {
	if _, set := lookup("GOGC"); set {
		return
	}
	if _, set := lookup("GOMEMLIMIT"); set {
		return
	}
	setPercent(hostGCPercent)
	setLimit(hostMemoryLimit)
}
