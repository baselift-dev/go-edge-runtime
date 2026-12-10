package runtime

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const poolCounterSource = `let counter=0;Deno.serve(()=>Response.json({counter:++counter}));`

func pooledInvoke(t *testing.T, m *Manager, w *Worker) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", m.controlURL+"/workers/"+w.ID, nil)
	req.Header.Set(authHeader, m.controlToken)
	req.Header.Set(urlHeader, "http://pool.test/")
	response := httptest.NewRecorder()
	m.controlHandler(response, req)
	return response
}

func TestPoolLimitsArePerServiceAndForceCanOverflow(t *testing.T) {
	m, firstRoot := fixtureManager(t, poolCounterSource, 1)
	secondRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(secondRoot, "index.ts"), []byte(poolCounterSource), 0600); err != nil {
		t.Fatal(err)
	}
	first := createTestWorker(t, m, WorkerOptions{ServicePath: firstRoot})
	second := createTestWorker(t, m, WorkerOptions{ServicePath: secondRoot})
	if reused := createTestWorker(t, m, WorkerOptions{ServicePath: firstRoot}); reused != first {
		t.Fatal("another service displaced the first worker")
	}
	workers := []*Worker{first, second}
	for i := 0; i < 3; i++ {
		workers = append(workers, createTestWorker(t, m, WorkerOptions{ServicePath: firstRoot, ForceCreate: true}))
	}
	for _, worker := range workers {
		response := pooledInvoke(t, m, worker)
		if response.Code != 200 || response.Body.String() != `{"counter":1}` {
			t.Fatalf("forced creation retired another worker: %d %s", response.Code, response.Body.String())
		}
	}
	m.mu.Lock()
	used := m.pools[firstRoot].used
	m.mu.Unlock()
	if used != 1 {
		t.Fatalf("overflow consumed semaphore permits: %d", used)
	}
}

func TestPoolRotatesForcedWorkers(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 2)
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
		if w != first && w != second {
			t.Fatal("reuse created another worker")
		}
		seen[w.ID]++
	}
	if seen[first.ID] != 2 || seen[second.ID] != 2 {
		t.Fatalf("uneven rotation: %v", seen)
	}
}

func TestPoolRequestReservationsReleaseAfterResponse(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 2)
	m.Config.Policy = "per_request"
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if first == second {
		t.Fatal("create reused a reserved worker")
	}
	type result struct {
		worker *Worker
		err    error
	}
	resultCh := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { w, err := m.Create(ctx, WorkerOptions{ServicePath: root}); resultCh <- result{w, err} }()
	select {
	case r := <-resultCh:
		t.Fatalf("reservation was reused before fetch: %+v", r)
	case <-time.After(80 * time.Millisecond):
	}
	if response := pooledInvoke(t, m, first); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	select {
	case r := <-resultCh:
		if r.err != nil || r.worker != first {
			t.Fatalf("idle notification: %+v", r)
		}
	case <-ctx.Done():
		t.Fatal("pool did not wake after the response")
	}
	blocked, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	if _, err := m.Create(blocked, WorkerOptions{ServicePath: root}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reserved workers did not exhaust permits: %v", err)
	}
}

func TestPoolOneshotForcesOnePermitAndIgnoresForce(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 8)
	m.Config.Policy = "oneshot"
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := m.Create(ctx, WorkerOptions{ServicePath: root, ForceCreate: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("oneshot force bypassed the fence: %v", err)
	}
	if response := pooledInvoke(t, m, first); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	if second == first {
		t.Fatal("oneshot worker was reused")
	}
	if response := pooledInvoke(t, m, second); response.Code != 200 || response.Body.String() != `{"counter":1}` {
		t.Fatalf("oneshot state: %d %s", response.Code, response.Body.String())
	}
}

func TestPoolCloseCancelsCapacityWait(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 1)
	m.Config.Policy = "per_request"
	createTestWorker(t, m, WorkerOptions{ServicePath: root})
	result := make(chan error, 1)
	go func() { _, err := m.Create(context.Background(), WorkerOptions{ServicePath: root}); result <- err }()
	select {
	case err := <-result:
		t.Fatalf("reserved capacity did not block: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.Close(ctx)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("create succeeded during shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("capacity waiter survived manager shutdown")
	}
}

func TestPoolReservationLastsUntilStreamCompletes(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response(new ReadableStream({async start(c){c.enqueue(new Uint8Array([1]));await new Promise(r=>setTimeout(r,250));c.enqueue(new Uint8Array([2]));c.close()}})));`, 1)
	m.Config.Policy = "per_request"
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	server := httptest.NewServer(http.HandlerFunc(m.controlHandler))
	defer server.Close()
	req, err := http.NewRequest("GET", server.URL+"/workers/"+w.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(authHeader, m.controlToken)
	req.Header.Set(urlHeader, "http://pool.test/stream")
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	first := make([]byte, 1)
	if _, err := io.ReadFull(response.Body, first); err != nil || first[0] != 1 {
		t.Fatalf("first chunk: %v %v", first, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := m.Create(ctx, WorkerOptions{ServicePath: root}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("worker reused before response EOF: %v", err)
	}
	if body, err := io.ReadAll(response.Body); err != nil || len(body) != 1 || body[0] != 2 {
		t.Fatalf("last chunk: %v %v", body, err)
	}
	if reused := createTestWorker(t, m, WorkerOptions{ServicePath: root}); reused != w {
		t.Fatal("completed stream did not release the reservation")
	}
}

func TestPendingAdmissionRecentIsBoundedByGrace(t *testing.T) {
	w := &Worker{}
	if pendingAdmissionRecent(w, time.Second) {
		t.Fatal("worker without a lease reported a recent handoff")
	}
	reservePendingAdmission(w)
	if !pendingAdmissionRecent(w, time.Second) {
		t.Fatal("fresh lease is not recent")
	}
	// Age the reservation past the grace while the lease itself stays valid.
	w.pendingAdmissionUntil.Store(time.Now().Add(pendingAdmissionLease - 2*time.Second).UnixNano())
	if pendingAdmissionRecent(w, time.Second) || !pendingAdmissionActive(w) {
		t.Fatal("aged lease should stay active but not recent")
	}
	consumePendingAdmission(w)
	if pendingAdmissionRecent(w, time.Second) {
		t.Fatal("consumed lease reported a recent handoff")
	}
}
