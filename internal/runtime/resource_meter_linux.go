package runtime

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const resourceMagic uint64 = 0x4745454d00000003
const resourceMapSize = 4096

type resourceMeter struct {
	mu   sync.RWMutex
	data []byte
	last resourceSnapshot
}
type resourceSnapshot struct {
	ControlInitialized    bool
	RuntimeError          string
	RuntimeErrorTruncated bool
	PendingBackground     uint64
	BackgroundInitialized bool
	MemCheck              memCheckState

	CompletedCPU, ActiveCPU, Epoch                                        uint64
	Active                                                                bool
	CPU, Heap, External, Allocated, Polls, Evaluations, AllocatedAtSample uint64
	Attached, LimitHit, MemoryValid                                       bool
}

// The descriptor is inherited only by the independent engine. It is closed
// immediately after mapping there and never enters Deno's resource table.
func newResourceMeter(limit, multiplier uint64) (*resourceMeter, *os.File, error) {
	fd, err := unix.MemfdCreate("go-edge-resources", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), "go-edge-resources")
	failed := true
	defer func() {
		if failed {
			file.Close()
		}
	}()
	if err = file.Truncate(resourceMapSize); err != nil {
		return nil, nil, err
	}
	header := make([]byte, 112)
	binary.LittleEndian.PutUint64(header, resourceMagic)
	binary.LittleEndian.PutUint64(header[88:], limit)
	binary.LittleEndian.PutUint64(header[104:], multiplier)
	if _, err = file.WriteAt(header, 0); err != nil {
		return nil, nil, err
	}
	if _, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, nil, err
	}
	data, err := unix.Mmap(fd, 0, resourceMapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	failed = false
	return &resourceMeter{data: data}, file, nil
}
func (m *resourceMeter) readCPU(sample resourceSnapshot, word func(int) uint64) resourceSnapshot {
	sample.CompletedCPU = word(120)
	sample.PendingBackground = word(160)
	sample.BackgroundInitialized = word(168) == 1
	sample.ControlInitialized = word(272) == 1
	if length := word(280); length > 0 && length <= 3072 {
		sample.RuntimeError = string(m.data[296 : 296+length])
		sample.RuntimeErrorTruncated = word(288) != 0
	}
	for attempt := 0; attempt < 16; attempt++ {
		seq := word(144)
		if seq&1 != 0 {
			continue
		}
		epoch := word(136)
		active := word(80) != 0
		activeCPU, sampledEpoch := word(128), word(152)
		if seq != word(144) || epoch != word(136) || active != (word(80) != 0) {
			continue
		}
		sample.Epoch = epoch
		if active && epoch == sampledEpoch {
			sample.Active = true
			sample.ActiveCPU = activeCPU
		}
		break
	}
	return sample
}

func (m *resourceMeter) readLocked() (resourceSnapshot, error) {
	if len(m.data) == 0 {
		return m.last, nil
	}
	word := func(offset int) uint64 { return atomic.LoadUint64((*uint64)(unsafe.Pointer(&m.data[offset]))) }
	if word(0) != resourceMagic {
		return resourceSnapshot{}, errors.New("invalid engine resource mapping version")
	}
	for attempts := 0; attempts < 16; attempts++ {
		seq := word(40)
		if seq&1 != 0 {
			continue
		}
		sample := resourceSnapshot{CPU: word(8), Heap: word(16), External: word(24), Allocated: word(32), Attached: word(48) == 1, Polls: word(64), Evaluations: word(72), LimitHit: word(96) != 0, AllocatedAtSample: word(112)}
		if seq == word(40) {
			sample.MemoryValid = true
			sample.MemCheck = memCheckState{Exceeded: word(176) != 0, Current: workerHeapStatistics{
				TotalHeapSize: word(184), TotalHeapSizeExecutable: word(192), TotalPhysicalSize: word(200),
				TotalAvailableSize: word(208), TotalGlobalHandlesSize: word(216), UsedGlobalHandlesSize: word(224),
				MallocedMemory: word(232), PeakMallocedMemory: word(240), UsedHeapSize: word(248), ExternalMemory: word(256),
			}}
			if seq != word(40) {
				continue
			}
			return m.readCPU(sample, word), nil
		}
	}
	return m.readCPU(resourceSnapshot{CPU: word(8), Attached: word(48) == 1, LimitHit: word(96) != 0, AllocatedAtSample: word(112)}, word), nil
}
func (m *resourceMeter) snapshot() (resourceSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.readLocked()
}
func (m *resourceMeter) close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.data) == 0 {
		return
	}
	m.last, _ = m.readLocked()
	unix.Munmap(m.data)
	m.data = nil
}

func (w *Worker) resourceReady() error {
	if w.resources == nil {
		return nil
	}
	sample, err := w.resources.snapshot()
	if err != nil {
		return err
	}
	if !sample.Attached || !sample.ControlInitialized || !sample.BackgroundInitialized {
		return errors.New("independent engine did not initialize its resource meter and control handler")
	}
	return nil
}

// Only the Go host writes control commands. Engine-owned CPU/memory fields are
// read atomically; application code receives neither the descriptor nor mapping.
func (m *resourceMeter) command(bits uint64) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.data) == 0 || atomic.LoadUint64((*uint64)(unsafe.Pointer(&m.data[272]))) != 1 {
		return false
	}
	atomic.OrUint64((*uint64)(unsafe.Pointer(&m.data[264])), bits)
	return true
}
