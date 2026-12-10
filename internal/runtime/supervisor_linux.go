package runtime

import (
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Linux clock ticks are 100 Hz on the supported Docker amd64/arm64 platforms.
// This is the compatibility fallback for an older, uninstrumented Deno engine.
func processUsage(pid int) (cpuMS, rssBytes uint64) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return
	}
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return
	}
	v := strings.Fields(string(b[i+1:]))
	if len(v) < 22 {
		return
	}
	u, _ := strconv.ParseUint(v[11], 10, 64)
	s, _ := strconv.ParseUint(v[12], 10, 64)
	rss, _ := strconv.ParseUint(v[21], 10, 64)
	return (u + s) * 10, rss * uint64(os.Getpagesize())
}

func (w *Worker) cpuAndRSS() (cpuMS, rssBytes uint64) {
	if w.resources != nil {
		// The instrumented path enforces isolate allocations directly. Process RSS
		// is still governed by the container-pressure watcher, not charged to this
		// isolate on each supervisor tick.
		if sample, err := w.resources.snapshot(); err == nil && sample.Attached {
			cpuMS = sample.CPU / uint64(time.Millisecond)
		}
	} else {
		cpuMS, rssBytes = processUsage(w.cmd.Process.Pid)
	}
	cpuMS += w.inferenceCPUNS.Load() / uint64(time.Millisecond)
	return
}

func (m *Manager) supervise(w *Worker) {
	interval := 20 * time.Millisecond
	if w.resources != nil {
		interval = 5 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	wall := value(w.Options.WorkerTimeoutMs, 400000)
	cpuLimit := value(w.Options.CPUTimeHardLimitMs, 2000)
	mem := saturatedProduct(value(w.Options.MemoryLimitMb, 256), 1024*1024)
	warnedWall, warnedCPU, warnedMemory := false, false, false
	var cpuTimers cpuTimerPolicy
	soft := value(w.Options.CPUTimeSoftLimitMs, 1000)
	// Native disables CPU supervision only when both limits are zero. A
	// single zero remains a real threshold, including a zero hard limit.
	cpuEnabled := soft != 0 || cpuLimit != 0
	wallPct := value(m.Config.BeforeUnloadWallPct, 90)
	cpuPct := value(m.Config.BeforeUnloadCPUPct, 90)
	memoryPct := value(m.Config.BeforeUnloadMemoryPct, 90)
	memoryQueryPct := uint64(80)
	if memoryPct > 0 && memoryPct < memoryQueryPct {
		memoryQueryPct = memoryPct
	}
	wallAlert := afterMillisecondsRatio(w.supervisionStart, wall, wallPct)
	wallRetire := afterMillisecondsRatio(w.supervisionStart, wall, 50)
	// Retirement fences new requests, but pending promises retain the worker
	// until they settle or a hard resource budget expires. Query asynchronously
	// so an engine blocked in JavaScript cannot stall CPU/wall supervision.
	queryCtx, cancelQuery := context.WithCancel(m.ctx)
	defer cancelQuery()
	idleReply := make(chan bool, 1)
	retiring, querying, idle := false, false, false
	var nextQuery time.Time
	memoryReply := make(chan engineMemorySample, 1)
	memoryQuerying := false
	var nextMemoryQuery, rssOverLimitSince time.Time
	for {
		select {
		case <-w.done:
			return
		case <-m.ctx.Done():
			return
		case idle = <-idleReply:
			querying = false
		case sample := <-memoryReply:
			memoryQuerying = false
			if sample.valid {
				w.engineMemory.Store(&sample)
			}
		case <-ticker.C:
			cpu, rss := w.cpuAndRSS()
			now := time.Now()
			spentCPU, memoryGrowth := usedSince(cpu, w.cpuBaseline.Load()), usedSince(rss, w.baseRSS)
			engineMemory := uint64(0)
			var memoryUpdated time.Time
			if sample := w.engineMemory.Load(); sample != nil {
				engineMemory, memoryUpdated = sample.used, sample.at
			}
			cpuStop := cpuEnabled && spentCPU >= cpuLimit
			cpuRetire := cpuEnabled && usedSince(cpu, w.baseCPU) >= soft
			memoryLimitHit := false
			if w.resources != nil {
				sample, err := w.resources.snapshot()
				if err != nil || !sample.Attached {
					m.stopWorker(w, "TerminationRequested")
					return
				}
				memoryLimitHit = sample.LimitHit
				if m.Config.Policy == "per_worker" {
					completedMS := (sample.CompletedCPU + w.inferenceCPUNS.Load()) / uint64(time.Millisecond)
					cpuRetire, cpuStop = cpuTimers.evaluate(soft, cpuLimit, cpuTimerSample{
						completedMS: usedSince(completedMS, w.baseCPU), activeNS: sample.ActiveCPU, epoch: sample.Epoch, active: sample.Active,
					})
					// A zero initial native POSIX alarm is disarmed. Keep the hard budget
					// effective for an unyielding worker; the native defect is separate.
					if soft == 0 && cpuLimit > 0 && spentCPU >= cpuLimit {
						cpuStop = true
					}
				}
				if sample.MemoryValid {
					engineMemory = sample.Heap + sample.External + usedSince(sample.Allocated, sample.AllocatedAtSample)
					memoryUpdated = now
					w.engineMemory.Store(&engineMemorySample{used: engineMemory, valid: true, at: now})
				}
			}
			if wall > 0 && wallPct > 0 && !warnedWall && !now.Before(wallAlert) {
				warnedWall = true
				_ = m.signalWorker(w, syscall.SIGUSR1, false)
			}
			if cpuLimit > 0 && cpuPct > 0 && !warnedCPU && spentCPU >= percentage(cpuLimit, cpuPct) {
				warnedCPU = true
				_ = m.signalWorker(w, syscall.SIGUSR2, false)
			}
			if memoryPct > 0 && !warnedMemory && engineMemory > percentage(mem, memoryPct) {
				warnedMemory = true
				_ = m.signalWorker(w, syscall.SIGHUP, false)
			}
			if cpuStop {
				m.stopWorker(w, "CPUTime")
				return
			}
			deadline := w.wallDeadline.Load()
			if wall > 0 && deadline != nil && now.After(*deadline) {
				if m.Config.Policy == "per_request" && w.active.Load() > 0 {
					w.resetWallDeadline(now)
					continue
				}
				m.stopWorker(w, "WallClockTime")
				return
			}
			if memoryGrowth <= mem {
				rssOverLimitSince = time.Time{}
			} else if rssOverLimitSince.IsZero() {
				rssOverLimitSince = now
			}
			// A responsive isolate below its allocation budget may have large
			// process RSS from allocator/transport memory. For blocked JavaScript,
			// retain a bounded RSS fallback while the V8 old-space limit applies.
			unresponsive := w.resources == nil && !rssOverLimitSince.IsZero() && now.Sub(rssOverLimitSince) >= 250*time.Millisecond && now.Sub(memoryUpdated) >= 250*time.Millisecond
			if engineMemory >= mem || memoryLimitHit || unresponsive {
				m.stopWorker(w, "Memory")
				return
			}
			if w.resources == nil && rss > percentage(mem, memoryQueryPct) && !memoryQuerying && !now.Before(nextMemoryQuery) {
				memoryQuerying = true
				nextMemoryQuery = now.Add(100 * time.Millisecond)
				go func() {
					sample := m.sampleEngineMemory(queryCtx, w)
					select {
					case memoryReply <- sample:
					case <-queryCtx.Done():
					}
				}()
			}
			if m.Config.Policy == "per_worker" && (cpuRetire || (wall > 0 && !now.Before(wallRetire))) {
				if !retiring {
					m.retireWorker(w)
					retiring = true
				}
				if w.stopping.Load() {
					// A beforeunload handler may itself block. Keep enforcing hard
					// limits until process exit, even after requesting early drop.
					continue
				}
				if w.active.Load() != 0 || w.hostTasks.Load() != 0 {
					idle = false
					continue
				}
				if pendingAdmissionRecent(w, retiredHandoffGrace) {
					// A create() just handed this worker out; let its fetch
					// arrive and receive the retryable retirement error.
					continue
				}
				if idle {
					m.stopWorker(w, "EarlyDrop")
					continue
				}
				if !querying && !now.Before(nextQuery) {
					querying = true
					nextQuery = now.Add(100 * time.Millisecond)
					go func() {
						result := m.workerCanDrop(queryCtx, w)
						select {
						case idleReply <- result:
						case <-queryCtx.Done():
						}
					}()
				}
			}
		}
	}
}

func percentage(n, pct uint64) uint64 { return n/100*pct + n%100*pct/100 }

func (m *Manager) signalWorker(w *Worker, signal syscall.Signal, group bool) error {
	var command uint64
	switch signal {
	case syscall.SIGUSR1:
		command = 1
	case syscall.SIGUSR2:
		command = 2
	case syscall.SIGHUP:
		command = 4
	case syscall.SIGINT:
		command = 8
	case syscall.SIGTERM:
		command = 16
	}
	if command != 0 && w.resources.command(command) {
		return nil
	}
	pid := w.cmd.Process.Pid
	if group {
		pid = -pid
	}
	return syscall.Kill(pid, signal)
}
