package inference

import "context"

type cpuUsageKey struct{}
type cpuScopeKey struct{}

// WithCPUUsage attributes completed local inference work to its calling worker.
// Model downloads and session initialization are excluded, as in native's
// spawn_cpu_accumul_blocking_scope. A scope includes GTE tokenization and pooling.
func WithCPUUsage(ctx context.Context, report func(uint64)) context.Context {
	return context.WithValue(ctx, cpuUsageKey{}, report)
}

func beginCPU(ctx context.Context) (context.Context, func()) {
	report, _ := ctx.Value(cpuUsageKey{}).(func(uint64))
	if report == nil || ctx.Value(cpuScopeKey{}) != nil {
		return ctx, func() {}
	}
	return context.WithValue(ctx, cpuScopeKey{}, true), measureThreadCPU(report)
}
