package inference

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func burnThreadCPU(t *testing.T, duration time.Duration) {
	t.Helper()
	var start, now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &start); err != nil {
		t.Fatal(err)
	}
	for now.Nano()-start.Nano() < duration.Nanoseconds() {
		if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &now); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCPUUsageExcludesSleepOtherThreadsAndNestedScopes(t *testing.T) {
	var sleepCPU, workCPU atomic.Uint64
	var callbacks atomic.Int32
	ctx := WithCPUUsage(context.Background(), func(ns uint64) { sleepCPU.Add(ns) })
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx := WithCPUUsage(context.Background(), func(ns uint64) { workCPU.Add(ns); callbacks.Add(1) })
		ctx, outer := beginCPU(ctx)
		defer outer()
		_, inner := beginCPU(ctx)
		defer inner()
		burnThreadCPU(t, 80*time.Millisecond)
	}()
	_, finish := beginCPU(ctx)
	time.Sleep(160 * time.Millisecond)
	finish()
	wg.Wait()
	if used := sleepCPU.Load(); used > uint64(30*time.Millisecond) {
		t.Fatalf("sleep charged CPU from another thread or wall clock: %s", time.Duration(used))
	}
	if used := workCPU.Load(); used < uint64(80*time.Millisecond) || used > uint64(150*time.Millisecond) {
		t.Fatalf("CPU work double counted or missing: %s", time.Duration(used))
	}
	if callbacks.Load() != 1 {
		t.Fatalf("nested inference charged twice: %d callbacks", callbacks.Load())
	}
}

func TestRealInferenceChargesOnlyCallingOwner(t *testing.T) {
	requireLibrary(t)
	s := new(Store)
	defer s.Close()
	var one, two atomic.Uint64
	ctxOne := WithCPUUsage(WithOwner(context.Background(), "one"), func(ns uint64) { one.Add(ns) })
	ctxTwo := WithCPUUsage(WithOwner(context.Background(), "two"), func(ns uint64) { two.Add(ns) })
	info, err := s.Load(ctxOne, model(t, "float32"))
	if err != nil {
		t.Fatal(err)
	}
	if one.Load() != 0 {
		t.Fatal("model loading incorrectly charged as inference")
	}
	input := map[string]Tensor{"x": {Type: "float32", Dims: []int64{3}, Data: floats(1, 2, 3)}, "y": {Type: "float32", Dims: []int64{3}, Data: floats(4, 5, 6)}}
	for i := 0; i < 30; i++ {
		if _, err := s.Run(ctxOne, info.ID, input); err != nil {
			t.Fatal(err)
		}
	}
	before := one.Load()
	if before == 0 || two.Load() != 0 {
		t.Fatalf("owner one accounting: %d, %d", before, two.Load())
	}
	if _, err := s.Run(ctxTwo, info.ID, input); err != nil {
		t.Fatal(err)
	}
	if one.Load() != before || two.Load() == 0 {
		t.Fatalf("owner two affected another budget: %d, %d", one.Load(), two.Load())
	}
}
