package runtime

import (
	"context"
	"time"
)

func (m *Manager) Cleanup(timeout time.Duration) int {
	return m.cleanup(context.Background(), timeout)
}

// timeout bounds acknowledgement collection, not worker idle age. Native sends
// every request before awaiting replies. Expiration (including zero) does not
// retract requests already sent to supervisors. Only per_worker consumes them.
func (m *Manager) cleanup(ctx context.Context, timeout time.Duration) int {
	return m.cleanupWithOptions(ctx, timeout, false)
}

const cleanupRescanInterval = 10 * time.Millisecond

func (m *Manager) cleanupWithOptions(ctx context.Context, timeout time.Duration, forcePending bool) int {
	started := time.Now()
	deadline := started.Add(timeout)
	count := 0
	firstPass := true
	for {
		m.mu.Lock()
		if firstPass && forcePending {
			for _, worker := range m.workers {
				worker.pendingAdmissions.Store(0)
				worker.pendingAdmissionUntil.Store(0)
			}
		}
		if m.closing || m.Config.Policy != "per_worker" {
			m.mu.Unlock()
			return count
		}
		var candidates []*Worker
		for _, worker := range m.workers {
			if m.beginIdleCheckLocked(worker, nil) {
				candidates = append(candidates, worker)
			}
		}
		// An explicit cleanup can race the final response/host-task transition
		// of a worker. Keep a bounded rescan opportunity so a transiently
		// ineligible worker is not lost forever; memory-pressure cleanup and
		// zero-deadline cleanup retain their original one-shot behavior.
		potential := forcePending && timeout > 0 && m.cleanupPotentialLocked()
		m.cleanupWG.Add(len(candidates))
		m.mu.Unlock()

		if len(candidates) == 0 {
			if !forcePending || timeout <= 0 || !potential {
				return count
			}
			firstPass = false
			wait := cleanupRescanInterval
			if remaining := time.Until(deadline); remaining < wait {
				wait = remaining
			}
			if wait <= 0 {
				return count
			}
			rescanTimer := time.NewTimer(wait)
			select {
			case <-rescanTimer.C:
			case <-ctx.Done():
				rescanTimer.Stop()
				return count
			case <-m.bootCtx.Done():
				rescanTimer.Stop()
				return count
			}
			continue
		}

		ack := make(chan bool, len(candidates))
		for _, worker := range candidates {
			go func() {
				defer m.cleanupWG.Done()
				dropped := m.tryDropIdle(m.bootCtx, worker)
				m.finishIdleCheck(worker)
				ack <- dropped
			}()
		}

		remaining := timeout
		if timeout > 0 {
			remaining = time.Until(deadline)
			if remaining < 0 {
				remaining = 0
			}
		}
		timer := time.NewTimer(remaining)
		complete := true
		for range candidates {
			select {
			case dropped := <-ack:
				if dropped {
					count++
				}
			case <-timer.C:
				complete = false
				break
			case <-ctx.Done():
				complete = false
				break
			case <-m.bootCtx.Done():
				complete = false
				break
			}
			if !complete {
				break
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if !complete || timeout <= 0 || !forcePending || time.Now().After(deadline) {
			return count
		}

		m.mu.Lock()
		potential = m.cleanupPotentialLocked()
		m.mu.Unlock()
		if !potential {
			return count
		}
		firstPass = false
		wait := cleanupRescanInterval
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		if wait <= 0 {
			return count
		}
		rescanTimer := time.NewTimer(wait)
		select {
		case <-rescanTimer.C:
		case <-ctx.Done():
			rescanTimer.Stop()
			return count
		case <-m.bootCtx.Done():
			rescanTimer.Stop()
			return count
		}
	}
}

// cleanupPotentialLocked reports whether a live per-worker entry may become
// cleanup-eligible after a response, host task, or idle query settles.
// Manager.mu must be held by the caller.
func (m *Manager) cleanupPotentialLocked() bool {
	for _, worker := range m.workers {
		if worker.Kind == "user" && worker.pool != nil && worker.poolAvailable && !worker.retired.Load() {
			return true
		}
	}
	return false
}

// Both cleanup and memory reclamation fence pool reuse before asking the
// engine. Existing handles may still fetch; their admissions invalidate this
// snapshot even when their responses finish before the idle reply arrives.
func (m *Manager) beginIdleCheckLocked(worker, owner *Worker) bool {
	if !m.idleCandidate(worker, owner) || worker.idleCheck != nil {
		return false
	}
	worker.idleCheck = make(chan struct{})
	worker.idleCheckEpoch = worker.activityEpoch
	return true
}

func (m *Manager) finishIdleCheck(worker *Worker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	close(worker.idleCheck)
	worker.idleCheck = nil
	if worker.pool != nil {
		worker.pool.notify()
	}
}

func (m *Manager) tryDropIdle(ctx context.Context, worker *Worker) bool {
	if !m.workerCanDrop(ctx, worker) {
		return false
	}
	m.mu.Lock()
	eligible := m.idleCandidate(worker, nil) && worker.activityEpoch == worker.idleCheckEpoch && !worker.hardStopped.Load()
	if eligible {
		// Register the typed retirement result while holding the same lock that
		// makes the worker ineligible. This leaves no deletion/lookup race before
		// stopWorker sends the early-drop signal.
		m.rememberEarlyDropLocked(worker.ID, time.Now())
		m.retireWorkerLocked(worker)
	}
	m.mu.Unlock()
	if eligible {
		m.stopWorker(worker, "EarlyDrop")
		// workerCanDrop has already confirmed that no request or background
		// task can use the worker. Release host-owned ONNX sessions now rather
		// than waiting for the graceful child-process exit; the latter may
		// legitimately take the full graceful-exit window.
		m.inference.ReleaseOwner(worker.ID)
	}
	return eligible
}
