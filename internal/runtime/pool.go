package runtime

import (
	"context"
	"errors"
	"sync"
	"time"
)

const pendingAdmissionLease = 5 * time.Second

type pendingAdmissionContextKey struct{}

func withPendingAdmission(ctx context.Context) context.Context {
	return context.WithValue(ctx, pendingAdmissionContextKey{}, true)
}

func wantsPendingAdmission(ctx context.Context) bool {
	value, _ := ctx.Value(pendingAdmissionContextKey{}).(bool)
	return value
}

func reservePendingAdmission(w *Worker) {
	w.pendingAdmissions.Add(1)
	until := time.Now().Add(pendingAdmissionLease).UnixNano()
	for {
		previous := w.pendingAdmissionUntil.Load()
		if previous >= until || w.pendingAdmissionUntil.CompareAndSwap(previous, until) {
			return
		}
	}
}

func consumePendingAdmission(w *Worker) {
	until := w.pendingAdmissionUntil.Load()
	if until != 0 && time.Now().UnixNano() >= until {
		w.pendingAdmissions.Store(0)
		w.pendingAdmissionUntil.Store(0)
		return
	}
	for {
		current := w.pendingAdmissions.Load()
		if current <= 0 {
			return
		}
		if w.pendingAdmissions.CompareAndSwap(current, current-1) {
			if current == 1 {
				w.pendingAdmissionUntil.Store(0)
			}
			return
		}
	}
}

// retiredHandoffGrace bounds how long an idle worker that hit a soft CPU or
// wall-clock retirement waits for the fetch following its create(). Native's
// in-process create→fetch handoff is effectively instantaneous; the Go host
// crosses a control RPC, so the retirement can land inside that handoff and the
// fetch would find the worker already destroyed (non-retryable). Within the
// grace the fetch instead sees the retired worker and gets the retryable
// WorkerAlreadyRetired. The grace stays well below observable native timing: a
// fetch issued 250 ms after create still finds the worker destroyed.
const retiredHandoffGrace = 100 * time.Millisecond

// pendingAdmissionRecent reports whether the newest create→fetch lease on w was
// reserved within grace.
func pendingAdmissionRecent(w *Worker, grace time.Duration) bool {
	if !pendingAdmissionActive(w) {
		return false
	}
	reserved := w.pendingAdmissionUntil.Load() - int64(pendingAdmissionLease)
	return time.Now().UnixNano() < reserved+int64(grace)
}

func pendingAdmissionActive(w *Worker) bool {
	if w.pendingAdmissions.Load() <= 0 {
		return false
	}
	until := w.pendingAdmissionUntil.Load()
	if until != 0 && time.Now().UnixNano() >= until {
		w.pendingAdmissions.Store(0)
		w.pendingAdmissionUntil.Store(0)
		return false
	}
	return true
}

func (m *Manager) earlyDropTTL() time.Duration {
	ttl := m.Config.RequestWait
	if m.Config.GracefulExit > ttl {
		ttl = m.Config.GracefulExit
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	return ttl
}

// Keep only idle-cleanup worker IDs long enough to preserve native's typed
// WorkerAlreadyRetired admission error when the main worker sends a request in
// the short gap between cleanup retirement and registry deletion. The fixed cap
// prevents churn from turning compatibility state into an unbounded registry of
// destroyed Worker objects.
func (m *Manager) rememberEarlyDropLocked(id string, now time.Time) {
	m.pruneEarlyDropsLocked(now)
	if _, exists := m.earlyDropTombstones[id]; exists {
		return
	}
	if m.earlyDropTombstones == nil {
		m.earlyDropTombstones = make(map[string]time.Time)
	}
	for len(m.earlyDropTombstones) >= earlyDropTombstoneLimit {
		m.popEarlyDropLocked()
	}
	expiresAt := now.Add(m.earlyDropTTL())
	m.earlyDropTombstones[id] = expiresAt
	m.earlyDropOrder = append(m.earlyDropOrder, earlyDropTombstone{id: id, expiresAt: expiresAt})
}

func (m *Manager) wasEarlyDroppedLocked(id string, now time.Time) bool {
	m.pruneEarlyDropsLocked(now)
	expiresAt, exists := m.earlyDropTombstones[id]
	return exists && now.Before(expiresAt)
}

func (m *Manager) retiredWorkerRetryable(w *Worker) bool {
	if w == nil || w.Kind != "user" || !w.retired.Load() {
		return false
	}
	if w.exitedRetired.Load() && !w.hardStopped.Load() {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wasEarlyDroppedLocked(w.ID, time.Now())
}

func (m *Manager) pruneEarlyDropsLocked(now time.Time) {
	for m.earlyDropHead < len(m.earlyDropOrder) {
		entry := m.earlyDropOrder[m.earlyDropHead]
		expiresAt, current := m.earlyDropTombstones[entry.id]
		if current && expiresAt.Equal(entry.expiresAt) && now.Before(expiresAt) {
			break
		}
		m.popEarlyDropLocked()
	}
	m.compactEarlyDropOrderLocked()
}

func (m *Manager) popEarlyDropLocked() {
	if m.earlyDropHead >= len(m.earlyDropOrder) {
		return
	}
	entry := m.earlyDropOrder[m.earlyDropHead]
	m.earlyDropHead++
	if expiresAt, current := m.earlyDropTombstones[entry.id]; current && expiresAt.Equal(entry.expiresAt) {
		delete(m.earlyDropTombstones, entry.id)
	}
}

func (m *Manager) compactEarlyDropOrderLocked() {
	if m.earlyDropHead < 1024 || m.earlyDropHead*2 < len(m.earlyDropOrder) {
		return
	}
	copy(m.earlyDropOrder, m.earlyDropOrder[m.earlyDropHead:])
	m.earlyDropOrder = m.earlyDropOrder[:len(m.earlyDropOrder)-m.earlyDropHead]
	m.earlyDropHead = 0
}

// Native has one registry/semaphore per service. All fields below, including a
// worker's pool fields, are protected by Manager.mu. A permit counts preparation
// or a live non-retired worker; forceCreate may overflow without a permit.
type servicePool struct {
	workers []*Worker
	next    int
	used    int
	changed chan struct{}
}

func (p *servicePool) notify() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *servicePool) pick(policy string) *Worker {
	if policy == "oneshot" {
		return nil
	}
	for i := 0; i < len(p.workers); i++ {
		if p.next >= len(p.workers) {
			p.next = 0
		}
		w := p.workers[p.next]
		p.next++
		if w.retired.Load() || !w.poolAvailable || w.idleCheck != nil {
			continue
		}
		if policy == "per_request" {
			// A create call reserves the worker, before fetch starts.
			w.poolAvailable = false
		}
		return w
	}
	return nil
}

func (p *servicePool) checkingIdle() bool {
	for _, worker := range p.workers {
		if worker.poolAvailable && worker.idleCheck != nil && !worker.retired.Load() {
			return true
		}
	}
	return false
}

// createReuseCache maps create payloads that once succeeded to their absolute
// service path. Their reuse decision depends only on that path: create
// validates the rest deterministically before it picks a pooled worker, and
// payloads with forceCreate or without a service path are never stored. The
// main worker sends the same payload for every request to a service, so
// such creates reuse a worker without decoding it again.
type createReuseCache struct {
	mu       sync.Mutex
	services map[string]string
}

const (
	createReuseEntries      = 256
	createReusePayloadBytes = 16 << 10
)

func (c *createReuseCache) service(payload []byte) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	service, ok := c.services[string(payload)]
	return service, ok
}

func (c *createReuseCache) remember(payload []byte, service string) {
	if len(payload) > createReusePayloadBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.services == nil || len(c.services) >= createReuseEntries {
		c.services = make(map[string]string)
	}
	c.services[string(payload)] = service
}

// reusePooled is createPooled's reuse step alone. It returns nil when create
// would wait or start a worker, so the caller takes the full path.
func (m *Manager) reusePooled(ctx context.Context, service string) *Worker {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || ctx.Err() != nil {
		return nil
	}
	p := m.pools[service]
	if p == nil {
		return nil
	}
	w := p.pick(m.Config.Policy)
	if w != nil && wantsPendingAdmission(ctx) {
		reservePendingAdmission(w)
	}
	return w
}

func (m *Manager) createPooled(ctx context.Context, o WorkerOptions) (*Worker, bool, error) {
	force := o.ForceCreate && m.Config.Policy != "oneshot"
	maximum := m.Config.MaxParallelism
	if m.Config.Policy == "oneshot" {
		maximum = 1
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		m.mu.Lock()
		if m.closing {
			m.mu.Unlock()
			return nil, false, errors.New("runtime is shutting down")
		}
		p := m.pools[o.ServicePath]
		if p == nil {
			p = &servicePool{changed: make(chan struct{})}
			m.pools[o.ServicePath] = p
		}
		if !force {
			if w := p.pick(m.Config.Policy); w != nil {
				if wantsPendingAdmission(ctx) {
					reservePendingAdmission(w)
				}
				m.mu.Unlock()
				return w, true, nil
			}
		}
		permit := p.used < maximum
		// A zero-deadline cleanup may still be querying this process. Do
		// not reuse it or create a replacement until the query decides:
		// pending waitUntil must retain the original worker and its state.
		if !force && (!permit || p.checkingIdle()) {
			changed := p.changed
			m.mu.Unlock()
			select {
			case <-changed:
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-m.bootCtx.Done():
				return nil, false, errors.New("runtime is shutting down")
			}
		}
		if permit {
			p.used++
		}
		m.mu.Unlock()

		// Only a real worker start needs pressure accounting. Keeping this off
		// the reuse path avoids rereading cgroup files for every request.
		m.relieveCreatePressure(ctx)
		if force && m.pidPressure() {
			m.relievePIDPressure(ctx)
		}
		w, err := m.startWorker(ctx, o, "user")
		m.mu.Lock()
		if err == nil && !w.retired.Load() {
			w.pool, w.poolPermit = p, permit
			w.poolAvailable = m.Config.Policy == "per_worker"
			p.workers = append(p.workers, w)
			if wantsPendingAdmission(ctx) {
				reservePendingAdmission(w)
			}
		} else if permit {
			p.used--
			p.notify()
		}
		m.mu.Unlock()
		return w, false, err
	}
}

func (m *Manager) retireWorker(w *Worker) {
	m.mu.Lock()
	m.retireWorkerLocked(w)
	m.mu.Unlock()
}

func (m *Manager) retireWorkerLocked(w *Worker) {
	w.retired.Store(true)
	p := w.pool
	if p != nil {
		if w.poolPermit {
			p.used--
			w.poolPermit = false
		}
		for i, candidate := range p.workers {
			if candidate == w {
				copy(p.workers[i:], p.workers[i+1:])
				p.workers[len(p.workers)-1] = nil
				p.workers = p.workers[:len(p.workers)-1]
				if i < p.next {
					p.next--
				}
				break
			}
		}
		w.pool, w.poolAvailable = nil, false
		p.notify()
	}
}

func (m *Manager) workerIdle(w *Worker) {
	m.mu.Lock()
	if w.pool != nil && !w.retired.Load() {
		if m.Config.Policy == "per_request" {
			w.poolAvailable = true
		}
		w.pool.notify()
	}
	m.mu.Unlock()
}
