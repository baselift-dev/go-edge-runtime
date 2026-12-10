package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Native creates a user worker as an in-process isolate (~25 ms). A Go user
// worker is a separate engine process, and exec, V8 platform setup and the
// engine's own bootstrap take ~35 ms before it reads its bootstrap input. A
// standby is a process for recently used options that has finished that phase
// and is blocked reading the input. No application module is loaded before
// the input arrives, so a standby has no application-visible state; adopting
// one only skips process startup.
//
// The options are the whole identity: memory limits are fixed when the engine
// starts, and every other value reaches the process through its input, which
// is prepared once with the standby. Adoption revalidates the cached executable
// and its sources exactly like a cache hit, so a source edit discards it.

const (
	// standbyTTL bounds how long an unused standby holds memory and PIDs.
	standbyTTL = 5 * time.Minute
	// standbyMemoryPct skips prewarming once the container is this full; idle
	// reclamation starts at 75%.
	standbyMemoryPct = 60
	// standbyEvictAge is how long a standby must go unused before another
	// key may take its slot. With more recreated keys than slots, replacing
	// fresh standbys would start processes that are discarded before use.
	standbyEvictAge = 30 * time.Second
	// standbySeenLimit bounds the record of recently created option keys.
	standbySeenLimit = 1024
)

var errStandbyIneligible = errors.New("worker options are not eligible for a standby process")

// standbyCandidate rejects options whose preparation reads live host state or
// can never use the compiled cache. launchWorker makes the final decision.
func (m *Manager) standbyCandidate(o WorkerOptions) bool {
	if m.Config.PrewarmWorkers <= 0 || m.inspector != nil || m.Config.DisableModuleCache {
		return false
	}
	if _, ok := o.Context["importMapPath"]; ok {
		return false
	}
	return o.MaybeEszip == nil && o.MaybeModuleCode == nil && len(o.StaticPatterns) == 0 &&
		o.S3FSConfig == nil && o.TmpFSConfig == nil && o.Permissions == nil && !o.NoModuleCache && !o.NoNpm
}

func standbyKey(o WorkerOptions) (string, bool) {
	raw, err := json.Marshal(o)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), true
}

// linkStandbyExecutable links an executable that is already in the compiled
// cache. A standby never compiles: it exists only for a graph a create has
// just published.
func (m *Manager) linkStandbyExecutable(ctx context.Context, w *Worker, dir, root, entry string, args []string, cacheable bool) (string, bool, error) {
	if !cacheable {
		return "", false, errStandbyIneligible
	}
	key := compiledKey(dir, root, entry, args)
	if key == "" {
		return "", false, errStandbyIneligible
	}
	output, hit, _, err := m.compiledCache.linkContext(ctx, key, dir)
	if err != nil {
		return "", false, err
	}
	if !hit {
		return "", false, errStandbyIneligible
	}
	w.standbyCacheKey, w.standbyBinary = key, output
	return output, true, nil
}

// prewarm starts a standby for o in the background once the same options have
// been created twice within standbyTTL, so a service created only once does
// not cost an unused process. When all Config.PrewarmWorkers slots are taken,
// it replaces the oldest standby unused for standbyEvictAge, or does nothing.
func (m *Manager) prewarm(o WorkerOptions) {
	if !m.standbyCandidate(o) {
		return
	}
	key, ok := standbyKey(o)
	if !ok {
		return
	}
	now := time.Now()
	m.mu.Lock()
	last, seen := m.standbySeen[key]
	if len(m.standbySeen) >= standbySeenLimit {
		for candidate, at := range m.standbySeen {
			if now.Sub(at) > standbyTTL {
				delete(m.standbySeen, candidate)
			}
		}
		if len(m.standbySeen) >= standbySeenLimit {
			clear(m.standbySeen)
		}
	}
	if m.standbySeen == nil {
		m.standbySeen = map[string]time.Time{}
	}
	m.standbySeen[key] = now
	if !seen || now.Sub(last) > standbyTTL || m.closing || m.standbys[key] != nil || m.prewarming[key] {
		m.mu.Unlock()
		return
	}
	var evicted *Worker
	if len(m.standbys)+len(m.prewarming) >= m.Config.PrewarmWorkers {
		for _, candidate := range m.standbys {
			if now.Sub(candidate.standbyAt) >= standbyEvictAge && (evicted == nil || candidate.standbyAt.Before(evicted.standbyAt)) {
				evicted = candidate
			}
		}
		if evicted == nil {
			m.mu.Unlock()
			return
		}
		delete(m.standbys, evicted.standbyKey)
	}
	if m.prewarming == nil {
		m.prewarming = map[string]bool{}
	}
	m.prewarming[key] = true
	m.mu.Unlock()
	if evicted != nil {
		m.discardStandby(evicted)
	}
	go func() {
		w := m.launchStandby(o)
		var discard *Worker
		m.mu.Lock()
		delete(m.prewarming, key)
		// The slot was reserved through m.prewarming; only shutdown or a
		// concurrent change of the limit can leave no room for it now.
		if w != nil && (m.closing || len(m.standbys) >= m.Config.PrewarmWorkers) {
			discard = w
			w = nil
		}
		if w != nil {
			w.standbyKey, w.standbyAt = key, time.Now()
			if m.standbys == nil {
				m.standbys = map[string]*Worker{}
			}
			m.standbys[key] = w
		}
		m.mu.Unlock()
		if discard != nil {
			m.discardStandby(discard)
		}
		if w != nil {
			time.AfterFunc(standbyTTL, func() { m.expireStandby(w) })
		}
	}()
}

func (m *Manager) launchStandby(o WorkerOptions) *Worker {
	if m.memoryRead != nil {
		if used, limit, limited := m.memoryRead(); limited && used > percentage(limit, standbyMemoryPct) {
			return nil
		}
	}
	if m.pidPressure() {
		return nil
	}
	w, err := m.launchWorker(m.bootCtx, o, "user", true)
	if err != nil {
		return nil
	}
	m.prewarmLaunches.Add(1)
	return w
}

// takeStandby removes a matching standby and registers it as a booting worker.
// It returns nil when the caller should start a process itself.
func (m *Manager) takeStandby(ctx context.Context, o WorkerOptions) *Worker {
	if !m.standbyCandidate(o) {
		return nil
	}
	key, ok := standbyKey(o)
	if !ok {
		return nil
	}
	m.mu.Lock()
	w := m.standbys[key]
	delete(m.standbys, key)
	m.mu.Unlock()
	if w == nil {
		return nil
	}
	if time.Since(w.standbyAt) > standbyTTL || !m.compiledCache.current(ctx, w.standbyCacheKey, w.standbyBinary) {
		m.discardStandby(w)
		return nil
	}
	m.mu.Lock()
	if m.closing || w.processExited {
		m.mu.Unlock()
		m.discardStandby(w)
		return nil
	}
	// Register before writing the input: the engine's first control call
	// looks the worker up by ID.
	w.standby = false
	now := time.Now()
	w.started = now
	w.lastUsed.Store(now.UnixNano())
	m.workers[w.ID] = w
	delete(m.earlyDropTombstones, w.ID)
	m.bootWG.Add(1)
	m.mu.Unlock()
	m.prewarmHits.Add(1)
	return w
}

// bootStandby gives an adopted standby its bootstrap input and waits for it
// like any newly started worker. takeStandby holds a bootWG reference for it.
func (m *Manager) bootStandby(ctx context.Context, w *Worker) (*Worker, error) {
	defer m.bootWG.Done()
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(m.bootCtx, cancel)
	defer stopCancel()
	defer cancel()
	_, err := w.standbyInput.Write(w.standbyBootstrap)
	if closeErr := w.standbyInput.Close(); err == nil {
		err = closeErr
	}
	w.standbyBootstrap = nil
	if err != nil {
		m.stopWorker(w, "TerminationRequested")
		return nil, err
	}
	return m.awaitWorkerBoot(ctx, w)
}

func (m *Manager) expireStandby(w *Worker) {
	m.mu.Lock()
	current := m.standbys[w.standbyKey] == w
	if current {
		delete(m.standbys, w.standbyKey)
	}
	m.mu.Unlock()
	if current {
		m.discardStandby(w)
	}
}

// dropStandbys releases every standby, for shutdown and resource pressure.
func (m *Manager) dropStandbys() {
	m.mu.Lock()
	list := make([]*Worker, 0, len(m.standbys))
	for key, w := range m.standbys {
		list = append(list, w)
		delete(m.standbys, key)
	}
	m.mu.Unlock()
	for _, w := range list {
		m.discardStandby(w)
	}
}

// discardStandby kills a standby that was removed from m.standbys and never
// adopted. Its exit goroutine removes the private directory.
func (m *Manager) discardStandby(w *Worker) {
	m.prewarmDiscards.Add(1)
	w.standbyInput.Close()
	m.mu.Lock()
	exited := w.processExited
	m.mu.Unlock()
	if !exited && w.cmd.Process != nil {
		_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
	}
}

// current reports whether output is still a link to key's cache entry and that
// entry's sources are unchanged, the same validation as a cache hit.
func (c *compiledCache) current(ctx context.Context, key, output string) bool {
	c.mu.Lock()
	entry := c.entries[key]
	validator := c.validateSources
	c.mu.Unlock()
	if entry == nil {
		return false
	}
	cached, err := os.Lstat(entry.path)
	if err != nil {
		return false
	}
	linked, err := os.Lstat(output)
	if err != nil || !os.SameFile(cached, linked) {
		return false
	}
	valid := false
	if validator != nil {
		valid = validator(ctx, entry.sources)
	} else {
		valid = sameCompiledSourcesContext(ctx, entry.sources)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return valid && c.entries[key] == entry
}
