package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestMixedZeroCPULimits(t *testing.T) {
	for _, policy := range []string{"per_worker", "per_request", "oneshot"} {
		for _, limits := range [][2]uint64{{0, 0}, {0, 1000}, {1000, 0}} {
			t.Run(fmt.Sprintf("%s/%d/%d", policy, limits[0], limits[1]), func(t *testing.T) {
				m, root := fixtureManager(t, `Deno.serve(()=>new Response("alive"));`, 1)
				m.Config.Policy = policy
				zero, soft, hard := uint64(0), limits[0], limits[1]
				w := createTestWorker(t, m, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &soft, CPUTimeHardLimitMs: &hard})
				alive := (soft == 0 && hard == 0) || (hard > 0 && policy != "per_worker")
				if !alive {
					select {
					case <-w.done:
					case <-time.After(2 * time.Second):
						t.Fatal("zero threshold did not retire worker")
					}
					response := pooledInvoke(t, m, w)
					var body map[string]string
					if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["name"] != "InvalidWorkerResponse" || body["message"] != "user worker not available" {
						t.Fatalf("fetch destroyed worker: %d %s", response.Code, response.Body.String())
					}
					return
				}
				select {
				case <-w.done:
					t.Fatal("disabled or unused CPU threshold terminated worker")
				case <-time.After(100 * time.Millisecond):
				}
				response := pooledInvoke(t, m, w)
				if response.Code != 200 || response.Body.String() != "alive" {
					t.Fatalf("CPU threshold: %d %s", response.Code, response.Body.String())
				}
			})
		}
	}
}

func TestRetiredWorkerErrorBeforeDestruction(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("alive"));`, 1)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	m.retireWorker(w)
	response := pooledInvoke(t, m, w)
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["name"] != "WorkerAlreadyRetired" || body["message"] != "request cannot be handled because the worker has already retired" {
		t.Fatalf("fetch retired worker: %d %s", response.Code, response.Body.String())
	}
}

func TestSoftRetiredWorkerWaitsForCreateFetchHandoff(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("alive"));`, 1)
	m.Config.Policy = "per_worker"
	zero, soft, hard := uint64(0), uint64(0), uint64(1000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The control /workers route reserves a create→fetch lease; a zero soft
	// limit then retires the worker before its first request.
	w, err := m.Create(withPendingAdmission(ctx), WorkerOptions{ServicePath: root, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &soft, CPUTimeHardLimitMs: &hard})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.addressReady:
	case <-w.done:
		t.Fatal("worker exited before its create→fetch handoff")
	case <-ctx.Done():
		t.Fatal("worker readiness timed out")
	}
	time.Sleep(retiredHandoffGrace / 2)
	response := pooledInvoke(t, m, w)
	var body map[string]string
	_ = json.Unmarshal(response.Body.Bytes(), &body)
	if body["name"] == "InvalidWorkerResponse" {
		t.Fatalf("fetch inside the handoff grace found the worker destroyed: %d %s", response.Code, response.Body.String())
	}
	// After the grace the retired worker exits; a later fetch matches native.
	select {
	case <-w.done:
	case <-time.After(2 * time.Second):
		t.Fatal("retired worker did not exit after the handoff")
	}
	response = pooledInvoke(t, m, w)
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["name"] != "InvalidWorkerResponse" {
		t.Fatalf("fetch after exit: %d %s", response.Code, response.Body.String())
	}
}
