package runtime

import (
	"context"
	"time"
)

const pidPressureCleanupTimeout = 500 * time.Millisecond

func (m *Manager) relieveCreatePressure(parent context.Context) {
	if m.memoryRead == nil {
		return
	}
	used, limit, limited := m.memoryRead()
	if !limited || used <= percentage(limit, 75) {
		return
	}
	ctx, cancel := context.WithTimeout(parent, pidPressureCleanupTimeout)
	defer cancel()
	m.reclaimIdleMemory(ctx, nil, 60)
}

func (m *Manager) pidPressure() bool {
	if m.pidUsage == nil {
		return false
	}
	current, limit, ok := m.pidUsage()
	return ok && pidsPressure(current, limit)
}

// relievePIDPressure retires idle force-created workers before admitting another
// process into a constrained cgroup. The cleanup is bounded and fail-open: if
// the engine does not acknowledge in time, normal admission reports the actual
// creation failure instead of hiding it behind an unbounded wait.
func (m *Manager) relievePIDPressure(parent context.Context) {
	if !m.pidCleanup.CompareAndSwap(false, true) {
		return
	}
	defer m.pidCleanup.Store(false)
	m.dropStandbys()
	ctx, cancel := context.WithTimeout(parent, pidPressureCleanupTimeout)
	defer cancel()
	_ = m.cleanup(ctx, pidPressureCleanupTimeout)
}
