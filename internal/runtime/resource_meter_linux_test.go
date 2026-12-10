package runtime

import (
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestResourceMeterInheritedDescriptor(t *testing.T) {
	if os.Getenv("GO_EDGE_RESOURCE_TEST_CHILD") == "1" {
		data, err := unix.Mmap(3, 0, resourceMapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Munmap(data)
		if err = unix.Ftruncate(3, resourceMapSize+1); err == nil {
			t.Fatal("child resized sealed mapping")
		}
		store := func(offset int, value uint64) { atomic.StoreUint64((*uint64)(unsafe.Pointer(&data[offset])), value) }
		store(48, 1)
		store(8, 987654321)
		store(16, 1024)
		store(24, 2048)
		store(32, 512)
		store(112, 128)
		store(160, 3)
		store(168, 1)
		store(176, 1)
		store(184, 8192)
		store(248, 6000)
		store(256, 4096)
		store(272, 1)
		copy(data[296:], "engine failure before exit")
		store(280, uint64(len("engine failure before exit")))
		return
	}
	meter, file, err := newResourceMeter(64<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer meter.close()
	defer file.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestResourceMeterInheritedDescriptor$")
	child.Env = append(os.Environ(), "GO_EDGE_RESOURCE_TEST_CHILD=1")
	child.ExtraFiles = []*os.File{file}
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	file.Close()
	sample, err := meter.snapshot()
	if err != nil || !sample.Attached || !sample.MemoryValid || sample.CPU != 987654321 || sample.AllocatedAtSample != 128 {
		t.Fatalf("invalid inherited sample: %+v %v", sample, err)
	}
	if sample.PendingBackground != 3 || !sample.BackgroundInitialized || !sample.ControlInitialized || !sample.MemCheck.Exceeded || sample.MemCheck.Current.UsedHeapSize != 6000 || sample.MemCheck.Current.ExternalMemory != 4096 || sample.RuntimeError != "engine failure before exit" {
		t.Fatalf("lost inherited resource state: %+v", sample)
	}
	// Exiting children close descriptors. Go still owns its mapping, and its
	// final sample remains readable while concurrent shutdown readers finish.
	var readers sync.WaitGroup
	for i := 0; i < 8; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for j := 0; j < 1000; j++ {
				got, err := meter.snapshot()
				if err != nil || got.CPU != sample.CPU {
					t.Errorf("lost final sample: %+v %v", got, err)
					return
				}
			}
		}()
	}
	meter.close()
	readers.Wait()
	meter.close()
}

func TestResourceMeterInterruptedMemoryWriterPreservesCPU(t *testing.T) {
	meter, file, err := newResourceMeter(64<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer meter.close()
	defer file.Close()
	data, err := unix.Mmap(int(file.Fd()), 0, resourceMapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(data)
	store := func(offset int, value uint64) { atomic.StoreUint64((*uint64)(unsafe.Pointer(&data[offset])), value) }
	// SIGKILL can stop the engine midway through publishing memory. That must
	// not discard its independently published CPU counter or limit notification.
	store(48, 1)
	store(40, 1)
	store(8, 456789)
	store(96, 1)
	sample, err := meter.snapshot()
	if err != nil || sample.MemoryValid || sample.CPU != 456789 || !sample.LimitHit {
		t.Fatalf("interrupted writer: %+v %v", sample, err)
	}
	meter.close()
	sample, err = meter.snapshot()
	if err != nil || sample.CPU != 456789 {
		t.Fatalf("closed interrupted mapping: %+v %v", sample, err)
	}
	// A final interrupted publication must retain the valid sample captured
	// before termination, rather than replacing shutdown memory with zeros.
	previous := map[string]any{"total": uint64(7000), "heap": uint64(3000), "external": uint64(4000)}
	worker := Worker{resources: meter, shutdownEvent: map[string]any{"memory_used": previous}}
	event := worker.shutdownUsageLocked("CPUTime")
	if event["memory_used"].(map[string]any)["total"] != uint64(7000) {
		t.Fatalf("lost shutdown memory: %+v", event)
	}
}

func TestResourceMeterIgnoresStaleCPUAlarmEpoch(t *testing.T) {
	meter, file, err := newResourceMeter(64<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer meter.close()
	defer file.Close()
	data, err := unix.Mmap(int(file.Fd()), 0, resourceMapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(data)
	store := func(offset int, value uint64) { atomic.StoreUint64((*uint64)(unsafe.Pointer(&data[offset])), value) }
	store(48, 1)
	store(80, 1)
	store(120, 123456)
	store(128, 999000000)
	store(136, 8)
	store(152, 7)
	sample, err := meter.snapshot()
	if err != nil || sample.Active || sample.ActiveCPU != 0 || sample.CompletedCPU != 123456 {
		t.Fatalf("stale alarm charged to a new poll: %+v %v", sample, err)
	}
	store(152, 8)
	sample, err = meter.snapshot()
	if err != nil || !sample.Active || sample.ActiveCPU != 999000000 {
		t.Fatalf("matching active poll missing: %+v %v", sample, err)
	}
	store(144, 1)
	sample, err = meter.snapshot()
	if err != nil || sample.Active || sample.CompletedCPU != 123456 {
		t.Fatalf("interrupted CPU publication: %+v %v", sample, err)
	}
}

func TestResourceCommandsRaceWithFinalClose(t *testing.T) {
	meter, file, err := newResourceMeter(64<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer meter.close()
	defer file.Close()
	data, err := unix.Mmap(int(file.Fd()), 0, resourceMapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(data)
	if meter.command(1) {
		t.Fatal("command accepted before engine handler initialization")
	}
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&data[272])), 1)
	for i := uint64(0); i < 5; i++ {
		if !meter.command(1 << i) {
			t.Fatal("initialized command rejected")
		}
	}
	if bits := atomic.LoadUint64((*uint64)(unsafe.Pointer(&data[264]))); bits != 31 {
		t.Fatalf("commands lost: %d", bits)
	}
	var writers sync.WaitGroup
	for i := 0; i < 8; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for j := 0; j < 1000; j++ {
				meter.command(1)
			}
		}()
	}
	meter.close()
	writers.Wait()
	if meter.command(1) {
		t.Fatal("command accepted after mapping close")
	}
}
