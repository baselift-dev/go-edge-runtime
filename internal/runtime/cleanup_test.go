package runtime

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCleanupDeadlineIsNotIdleAge(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ok"));`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	start := time.Now()
	if count := m.Cleanup(10 * time.Second); count != 1 {
		t.Fatalf("fresh worker cleanup acknowledged %d", count)
	}
	if time.Since(start) > time.Second {
		t.Fatal("cleanup waited for idle age or full deadline")
	}
	if next := createTestWorker(t, m, WorkerOptions{ServicePath: root}); next.ID == worker.ID {
		t.Fatal("acknowledged worker was reused")
	}
}

func TestCreateWaitsForOutstandingCleanupQuery(t *testing.T) {
	for _, background := range []bool{false, true} {
		name := "idle"
		if background {
			name = "pending-waitUntil"
		}
		t.Run(name, func(t *testing.T) {
			source := `Deno.serve(()=>new Response("ok"));`
			if background {
				source = `Deno.serve(()=>{EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,5000)));return new Response("ok")});`
			}
			m, root := fixtureManager(t, source, 2)
			started, release := make(chan struct{}, 1), make(chan struct{})
			m.transport.Proxy = func(request *http.Request) (*url.URL, error) {
				if request.URL.Path == "/_go-edge/idle" {
					started <- struct{}{}
					select {
					case <-release:
					case <-request.Context().Done():
					}
				}
				return nil, nil
			}
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
			if response := invokeTest(t, m, worker); response.Code != 200 {
				t.Fatal(response.Body.String())
			}
			m.Cleanup(0)
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("cleanup query did not start")
			}
			result := make(chan *Worker, 1)
			errors := make(chan error, 1)
			go func() {
				next, err := m.Create(context.Background(), WorkerOptions{ServicePath: root})
				result <- next
				errors <- err
			}()
			select {
			case <-result:
				close(release)
				t.Fatal("create raced ahead of an outstanding cleanup")
			case <-time.After(25 * time.Millisecond):
			}
			close(release)
			select {
			case next := <-result:
				if err := <-errors; err != nil {
					t.Fatal(err)
				}
				if (next.ID == worker.ID) != background {
					t.Fatalf("original worker reused=%v; pending work=%v", next.ID == worker.ID, background)
				}
				if response := invokeTest(t, m, next); response.Code != 200 {
					t.Fatal(response.Body.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("create was not notified after cleanup")
			}
		})
	}
}

func TestCreateAdmissionLeaseProtectsFreshWorker(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ok"));`, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	worker, _, err := m.create(withPendingAdmission(ctx), WorkerOptions{ServicePath: root})
	if err != nil {
		t.Fatal(err)
	}
	if count := m.Cleanup(time.Second); count != 0 {
		t.Fatalf("fresh create-to-fetch lease was cleaned up: %d", count)
	}
	if response := pooledInvoke(t, m, worker); response.Code != 200 || response.Body.String() != "ok" {
		t.Fatalf("leased worker fetch: %d %s", response.Code, response.Body.String())
	}
	if count := m.Cleanup(time.Second); count != 1 {
		t.Fatalf("consumed admission lease did not become idle: %d", count)
	}
}

func TestExplicitCleanupOverridesPendingAdmissionLease(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ok"));`, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	worker, _, err := m.create(withPendingAdmission(ctx), WorkerOptions{ServicePath: root})
	if err != nil {
		t.Fatal(err)
	}
	if !pendingAdmissionActive(worker) {
		t.Fatal("create did not reserve its admission lease")
	}
	if count := m.cleanupWithOptions(context.Background(), time.Second, true); count != 1 {
		t.Fatalf("explicit cleanup acknowledged %d workers", count)
	}
	if !worker.retired.Load() {
		t.Fatal("explicit cleanup did not retire the leased worker")
	}
}

func TestExplicitCleanupRetriesTransientIdleQuery(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,250)));return new Response("ok")});`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if response := pooledInvoke(t, m, worker); response.Code != 200 {
		t.Fatalf("warmup request failed: %d %s", response.Code, response.Body.String())
	}
	if count := m.cleanupWithOptions(context.Background(), time.Second, true); count != 1 {
		t.Fatalf("explicit cleanup did not retry transient idle query: %d", count)
	}
	select {
	case <-worker.done:
	case <-time.After(2 * time.Second):
		t.Fatal("retried cleanup did not terminate worker")
	}
}

func TestCleanupProtectsWaitUntilAndReservations(t *testing.T) {
	t.Run("waitUntil", func(t *testing.T) {
		m, root := fixtureManager(t, `let done=false;Deno.serve(req=>{if(new URL(req.url).pathname==="/start")EdgeRuntime.waitUntil(new Promise(r=>setTimeout(()=>{done=true;r()},400)));return new Response(String(done))});`, 1)
		worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
		out := httptest.NewRecorder()
		m.proxy(out, httptest.NewRequest("GET", "http://app/start", nil), worker, "")
		if out.Code != 200 || out.Body.String() != "false" {
			t.Fatal(out.Body.String())
		}
		if count := m.Cleanup(time.Second); count != 0 {
			t.Fatalf("pending work acknowledged: %d", count)
		}
		if next := createTestWorker(t, m, WorkerOptions{ServicePath: root}); next.ID != worker.ID {
			t.Fatal("worker with pending waitUntil was replaced")
		}
		deadline := time.Now().Add(time.Second)
		for {
			result := invokeTest(t, m, worker)
			if result.Code == 200 && result.Body.String() == "true" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("background completion lost: %d %s", result.Code, result.Body.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if count := m.Cleanup(time.Second); count != 1 {
			t.Fatalf("resolved work not cleaned: %d", count)
		}
	})
	t.Run("reservation", func(t *testing.T) {
		m, root := fixtureManager(t, poolCounterSource, 1)
		m.Config.Policy = "per_request"
		worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
		if count := m.Cleanup(time.Second); count != 0 {
			t.Fatalf("per-request cleanup: %d", count)
		}
		if result := pooledInvoke(t, m, worker); result.Code != 200 {
			t.Fatal(result.Body.String())
		}
		if count := m.Cleanup(time.Second); count != 0 {
			t.Fatalf("idle per-request cleanup: %d", count)
		}
	})
}

func TestZeroCleanupDeadlineDoesNotCancelDispatch(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ok"));`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	count := m.cleanup(ctx, 0)
	if count < 0 || count > 1 {
		t.Fatalf("invalid acknowledgement count: %d", count)
	}
	select {
	case <-worker.done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline retracted an already dispatched cleanup")
	}
}

func TestCleanupWaitsForListenerAfterPublicCreate(t *testing.T) {
	m, root := fixtureManager(t, `await new Promise(r=>setTimeout(r,30));Deno.serve(()=>new Response("ok"));`, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	worker, err := m.Create(ctx, WorkerOptions{ServicePath: root})
	if err != nil {
		t.Fatal(err)
	}
	if count := m.Cleanup(time.Second); count != 1 {
		t.Fatalf("newly booted worker cleanup: %d", count)
	}
	select {
	case <-worker.done:
	case <-ctx.Done():
		t.Fatal("cleanup did not terminate worker")
	}
}
