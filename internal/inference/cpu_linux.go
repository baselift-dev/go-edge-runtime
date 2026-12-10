package inference

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// Locking is necessary: a goroutine can otherwise resume on a different OS
// thread after a blocking C call. ORT is configured with one intra-op thread.
// CLOCK_THREAD_CPUTIME_ID excludes time asleep, awaiting I/O and other workers.
func measureThreadCPU(report func(uint64)) func() {
	runtime.LockOSThread()
	var before unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &before)
	return func() {
		defer runtime.UnlockOSThread()
		var after unix.Timespec
		if err == nil && unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &after) == nil {
			if delta := after.Nano() - before.Nano(); delta > 0 {
				report(uint64(delta))
			}
		}
	}
}
