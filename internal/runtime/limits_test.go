package runtime

import (
	"testing"
	"time"
)

func TestLargeNativeLimitsRemainLiveAcrossRequests(t *testing.T) {
	for _, policy := range []string{"per_worker", "per_request"} {
		t.Run(policy, func(t *testing.T) {
			m, root := fixtureManager(t, poolCounterSource, 1)
			m.Config.Policy = policy
			wall, cpu := uint64(9_000_000_000_000), uint64(0)
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &wall, CPUTimeSoftLimitMs: &cpu, CPUTimeHardLimitMs: &cpu})
			// Old UnixNano deadline overflow retired this worker at the first
			// 20ms supervisor tick, unlike native with this valid large wall budget.
			time.Sleep(120 * time.Millisecond)
			if response := pooledInvoke(t, m, worker); response.Code != 200 || response.Body.String() != `{"counter":1}` {
				t.Fatalf("large-budget first request: %d %s", response.Code, response.Body.String())
			}
			time.Sleep(80 * time.Millisecond)
			if response := pooledInvoke(t, m, worker); response.Code != 200 || response.Body.String() != `{"counter":2}` {
				t.Fatalf("large-budget next request: %d %s", response.Code, response.Body.String())
			}
		})
	}
}
