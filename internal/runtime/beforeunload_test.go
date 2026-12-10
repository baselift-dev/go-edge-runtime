package runtime

import (
	"testing"
)

func TestConfiguredBeforeUnloadWallRatio(t *testing.T) {
	for _, pct := range []uint64{0, 20, 90} {
		t.Run(map[uint64]string{0: "disabled", 20: "early", 90: "default"}[pct], func(t *testing.T) {
			m, root := fixtureManager(t, `let wall=false;addEventListener("beforeunload",e=>{if(e.detail.reason==="wall_clock")wall=true});Deno.serve(async()=>{await new Promise(r=>setTimeout(r,350));return Response.json({wall})});`, 2)
			m.Config.BeforeUnloadWallPct = &pct
			wall, cpu := uint64(1000), uint64(0)
			w := createTestWorker(t, m, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &wall, CPUTimeSoftLimitMs: &cpu, CPUTimeHardLimitMs: &cpu})
			want := `{"wall":false}`
			if pct == 20 {
				want = `{"wall":true}`
			}
			if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != want {
				t.Fatalf("configured beforeunload: %d %s", got.Code, got.Body.String())
			}
		})
	}
}
