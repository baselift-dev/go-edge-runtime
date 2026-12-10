package runtime

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/inference"
)

func containerMemoryReader() func() (uint64, uint64, bool) {
	groups, _ := os.ReadFile("/proc/self/cgroup")
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	locations := controllerCgroups(string(groups), string(mounts), "memory")
	return func() (uint64, uint64, bool) { return readContainerMemory(locations, os.ReadFile) }
}

// Return the visible cgroup with the highest working-set/limit ratio. Inactive
// file cache is reclaimable; ancestor limits may constrain a nested container.
func readContainerMemory(locations []cgroupLocation, read func(string) ([]byte, error)) (uint64, uint64, bool) {
	var used, limit uint64
	for _, group := range locations {
		for directory := group.directory; ; directory = filepath.Dir(directory) {
			limitName, usedName, cacheName := "memory.limit_in_bytes", "memory.usage_in_bytes", "total_inactive_file"
			if group.unified {
				limitName, usedName, cacheName = "memory.max", "memory.current", "inactive_file"
			}
			number := func(name string) (uint64, error) {
				data, err := read(filepath.Join(directory, name))
				if err != nil {
					return 0, err
				}
				return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
			}
			maximum, e1 := number(limitName)
			current, e2 := number(usedName)
			if e1 == nil && e2 == nil && maximum > 0 && maximum < 1<<62 {
				data, _ := read(filepath.Join(directory, "memory.stat"))
				for _, line := range strings.Split(string(data), "\n") {
					fields := strings.Fields(line)
					if len(fields) == 2 && fields[0] == cacheName {
						cache, _ := strconv.ParseUint(fields[1], 10, 64)
						if cache < current {
							current -= cache
						} else {
							current = 0
						}
						break
					}
				}
				if limit == 0 || float64(current)/float64(maximum) > float64(used)/float64(limit) {
					used, limit = current, maximum
				}
			}
			if directory == group.mount || directory == filepath.Dir(directory) {
				break
			}
		}
	}
	return used, limit, limit != 0
}

func (m *Manager) idleCandidate(w, owner *Worker) bool {
	return !m.closing && w != owner && w.Kind == "user" && w.pool != nil && w.poolAvailable && !pendingAdmissionActive(w) && !w.retired.Load() && w.active.Load() == 0 && w.hostTasks.Load() == 0
}

func (m *Manager) workerCanDrop(ctx context.Context, w *Worker) bool {
	// Before an application listener exists, the private engine counter gives
	// the same pending-waitUntil state without asking application HTTP to run.
	if w.resources != nil && w.addressReady != nil {
		select {
		case <-w.addressReady:
		default:
			if sample, err := w.resources.snapshot(); err == nil && sample.Attached && sample.BackgroundInitialized {
				return sample.PendingBackground == 0
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if w.addressReady != nil {
		select {
		case <-w.addressReady:
		case <-w.done:
			return false
		case <-ctx.Done():
			return false
		}
	}
	request, err := http.NewRequestWithContext(ctx, "GET", w.Address+"/_go-edge/idle", nil)
	if err != nil {
		return false
	}
	request.Header.Set(authHeader, w.Token)
	response, err := m.transport.RoundTrip(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	var status struct {
		Idle bool `json:"idle"`
	}
	return response.StatusCode == 200 && json.NewDecoder(io.LimitReader(response.Body, 128)).Decode(&status) == nil && status.Idle
}

type engineMemorySample struct {
	used  uint64
	valid bool
	at    time.Time
}

// RSS includes allocator retention and the private S3 transport isolate. Ask
// the user isolate for its live heap/external allocations before treating that
// process-wide signal as a user memory-limit violation.
func (m *Manager) sampleEngineMemory(ctx context.Context, w *Worker) engineMemorySample {
	ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, "GET", w.Address+"/_go-edge/memory", nil)
	if err != nil {
		return engineMemorySample{}
	}
	request.Header.Set(authHeader, w.Token)
	response, err := m.transport.RoundTrip(request)
	if err != nil {
		return engineMemorySample{}
	}
	defer response.Body.Close()
	var status struct {
		Heap     *uint64 `json:"heap"`
		External *uint64 `json:"external"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 128)).Decode(&status) != nil || status.Heap == nil || status.External == nil || *status.Heap > ^uint64(0)-*status.External {
		return engineMemorySample{}
	}
	return engineMemorySample{used: *status.Heap + *status.External, valid: true, at: time.Now()}
}

// Go's GC cannot account for ONNX's C allocations, and glibc may retain
// already-freed inference workspaces across different calling OS threads.
func releaseHostAllocatorMemory() {
	debug.FreeOSMemory()
	inference.ReleaseAllocatorMemory()
}

func (m *Manager) reclaimIdleMemory(ctx context.Context, owner *Worker, targetPct uint64) {
	m.reclaimIdleWithReader(ctx, owner, targetPct, m.memoryRead)
}

func (m *Manager) reclaimIdleWithReader(ctx context.Context, owner *Worker, targetPct uint64, read func() (uint64, uint64, bool)) {
	used, limit, limited := read()
	if !limited || used <= percentage(limit, targetPct) {
		return
	}
	// Standby processes hold no application state; release them before any
	// worker is asked to retire.
	m.dropStandbys()
	select {
	case m.pressureGate <- struct{}{}:
		defer func() { <-m.pressureGate }()
	case <-ctx.Done():
		return
	}
	// Serialize host collection with worker retirement. Collection never closes
	// sessions or changes owner counts. Worker retirement may start at a lower
	// target, but process-wide collection is expensive enough to reserve for
	// substantial pressure. Do not delay a critically full container behind the
	// one-second interval.
	used, limit, limited = read()
	hostReclaimPct := targetPct
	if hostReclaimPct < 70 {
		hostReclaimPct = 70
	}
	if limited && used > percentage(limit, hostReclaimPct) && m.hostMemoryReclaim != nil &&
		(m.lastHostReclaim.IsZero() || time.Since(m.lastHostReclaim) >= time.Second || used > percentage(limit, 90)) {
		before := used
		m.hostMemoryReclaim()
		m.lastHostReclaim = time.Now()
		used, limit, limited = read()
		slog.Info("released host allocator memory under pressure", "before_bytes", before, "after_bytes", used, "limit_bytes", limit)
	}
	if !limited || used <= percentage(limit, targetPct) {
		return
	}
	m.mu.Lock()
	var candidates []*Worker
	for _, worker := range m.workers {
		if m.idleCandidate(worker, owner) {
			candidates = append(candidates, worker)
		}
	}
	m.mu.Unlock()
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].lastUsed.Load() < candidates[j].lastUsed.Load() })
	for _, worker := range candidates {
		if ctx.Err() != nil {
			return
		}
		used, limit, limited = read()
		if !limited || used <= percentage(limit, targetPct) {
			return
		}
		m.mu.Lock()
		checking := m.beginIdleCheckLocked(worker, owner)
		m.mu.Unlock()
		if !checking {
			continue
		}
		dropped := m.tryDropIdle(ctx, worker)
		m.finishIdleCheck(worker)
		if !dropped {
			continue
		}
		slog.Info("retiring idle worker under memory pressure", "service", worker.Service, "working_set_bytes", used, "limit_bytes", limit, "target_pct", targetPct)
		select {
		case <-worker.done:
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) watchMemoryPressure() {
	defer close(m.pressureDone)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.bootCtx.Done():
			return
		case <-ticker.C:
			used, limit, limited := m.memoryRead()
			if limited && used > percentage(limit, 75) {
				m.reclaimIdleMemory(m.bootCtx, nil, 60)
			}
		}
	}
}
