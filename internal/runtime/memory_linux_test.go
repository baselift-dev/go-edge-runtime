package runtime

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCgroupWorkingSetAndAncestorPressure(t *testing.T) {
	locations := controllerCgroups("0::/a/b\n", "1 2 0:3 / /cg rw - cgroup2 cgroup rw\n", "memory")
	files := map[string]string{
		"/cg/a/b/memory.max": "max", "/cg/a/b/memory.current": "200",
		"/cg/a/memory.max": "1000", "/cg/a/memory.current": "900", "/cg/a/memory.stat": "anon 700\ninactive_file 100\n",
		"/cg/memory.max": "2000", "/cg/memory.current": "1900", "/cg/memory.stat": "inactive_file 100\n",
	}
	read := func(path string) ([]byte, error) {
		if value, ok := files[path]; ok {
			return []byte(value), nil
		}
		return nil, os.ErrNotExist
	}
	used, limit, ok := readContainerMemory(locations, read)
	if !ok || used != 1800 || limit != 2000 {
		t.Fatalf("ancestor pressure: %d/%d %v", used, limit, ok)
	}
	files["/cg/memory.max"] = "max"
	used, limit, ok = readContainerMemory(locations, read)
	if !ok || used != 800 || limit != 1000 {
		t.Fatalf("child working set: %d/%d %v", used, limit, ok)
	}
	files["/cg/a/memory.max"] = "max"
	if _, _, ok = readContainerMemory(locations, read); ok {
		t.Fatal("unlimited cgroup treated as a memory limit")
	}
}

func TestMemoryPressureFencesPoolReuseDuringIdleQuery(t *testing.T) {
	for _, background := range []bool{false, true} {
		name := "idle"
		if background {
			name = "waitUntil"
		}
		t.Run(name, func(t *testing.T) {
			source := `Deno.serve(()=>new Response("ok"));`
			if background {
				source = `Deno.serve(()=>{EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,5000)));return new Response("ok")});`
			}
			m, root := fixtureManager(t, source, 2)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			m.transport.Proxy = func(request *http.Request) (*url.URL, error) {
				if request.URL.Path == "/_go-edge/idle" {
					close(started)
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			finished := make(chan struct{})
			go func() {
				m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) { return 90, 100, true })
				close(finished)
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("idle query never started")
			}
			type creation struct {
				worker *Worker
				err    error
			}
			created := make(chan creation, 1)
			go func() { w, err := m.Create(ctx, WorkerOptions{ServicePath: root}); created <- creation{w, err} }()
			select {
			case result := <-created:
				t.Fatalf("pool reused or replaced a worker before idle query completed: %p %v", result.worker, result.err)
			case <-time.After(25 * time.Millisecond):
			}
			once.Do(func() { close(release) })
			select {
			case result := <-created:
				if result.err != nil {
					t.Fatal(result.err)
				}
				if (result.worker == worker) != background {
					t.Fatalf("reuse=%v, background=%v", result.worker == worker, background)
				}
				if response := invokeTest(t, m, result.worker); response.Code != 200 {
					t.Fatal(response.Body.String())
				}
			case <-ctx.Done():
				t.Fatal("create was not released after idle query")
			}
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal("reclamation did not finish")
			}
		})
	}
}

func TestCancelledMemoryQueryReleasesPoolFenceAndExcludesCleanup(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 1)
	started := make(chan struct{})
	m.transport.Proxy = func(request *http.Request) (*url.URL, error) {
		if request.URL.Path == "/_go-edge/idle" {
			close(started)
			<-request.Context().Done()
			return nil, request.Context().Err()
		}
		return nil, nil
	}
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan struct{})
	go func() {
		m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) { return 90, 100, true })
		close(finished)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("memory query did not start")
	}
	if count := m.Cleanup(time.Second); count != 0 {
		t.Fatalf("cleanup took an already fenced worker: %d", count)
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("cancelled query did not finish")
	}
	if reused := createTestWorker(t, m, WorkerOptions{ServicePath: root}); reused != worker {
		t.Fatal("cancellation retired the worker or left its pool blocked")
	}
	if response := invokeTest(t, m, worker); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
}

// An existing Worker handle can still fetch while its pool is being checked.
// A response containing idle=true must be invalidated by a newer request, even
// if that request has already completed and only its waitUntil remains pending.
func TestIdleReplyCannotRetireWorkerAfterNewRequestCompletes(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		name := "memory"
		if cleanup {
			name = "cleanup"
		}
		t.Run(name, func(t *testing.T) {
			m, root := fixtureManager(t, `Deno.serve(req=>{if(new URL(req.url).pathname==="/start")EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,5000)));return new Response("ok")});`, 1)
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
			address, _ := url.Parse(worker.Address)
			proxy := httputil.NewSingleHostReverseProxy(address)
			observed, release := make(chan struct{}), make(chan struct{})
			var once, firstReply sync.Once
			proxy.ModifyResponse = func(response *http.Response) error {
				if response.Request.URL.Path != "/_go-edge/idle" {
					return nil
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil {
					return err
				}
				response.Body = io.NopCloser(bytes.NewReader(body))
				firstReply.Do(func() {
					if !bytes.Contains(body, []byte(`"idle":true`)) {
						t.Errorf("initial query was not idle: %s", body)
					}
					close(observed)
					select {
					case <-release:
					case <-response.Request.Context().Done():
					}
				})
				return nil
			}
			server := httptest.NewServer(proxy)
			defer server.Close()
			defer once.Do(func() { close(release) })
			worker.Address = server.URL
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			finished := make(chan struct{})
			go func() {
				if cleanup {
					m.Cleanup(time.Second)
				} else {
					m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) { return 90, 100, true })
				}
				close(finished)
			}()
			select {
			case <-observed:
			case <-ctx.Done():
				t.Fatal("no idle reply")
			}
			out := httptest.NewRecorder()
			m.proxy(out, httptest.NewRequest("GET", "http://app/start", nil), worker, "")
			if out.Code != 200 {
				t.Fatal(out.Body.String())
			}
			once.Do(func() { close(release) })
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal("idle check did not finish")
			}
			if worker.retired.Load() {
				t.Fatal("stale idle reply retired a worker with new background work")
			}
			if m.workerCanDrop(ctx, worker) {
				t.Fatal("new waitUntil was lost")
			}
		})
	}
}

func TestCgroupV1NamespaceAndMountEscapes(t *testing.T) {
	locations := controllerCgroups("4:memory:/\n", `1 2 0:3 /docker/abc /cg\040memory rw - cgroup cgroup rw,memory`, "memory")
	if len(locations) != 1 || locations[0].directory != "/cg memory" || locations[0].unified {
		t.Fatalf("namespace mount: %#v", locations)
	}
	read := func(path string) ([]byte, error) {
		switch filepath.Base(path) {
		case "memory.limit_in_bytes":
			return []byte("512"), nil
		case "memory.usage_in_bytes":
			return []byte("500"), nil
		case "memory.stat":
			return []byte("inactive_file 0\ntotal_inactive_file 200\n"), nil
		}
		return nil, os.ErrNotExist
	}
	used, limit, ok := readContainerMemory(locations, read)
	if !ok || used != 300 || limit != 512 {
		t.Fatalf("v1 working set: %d/%d %v", used, limit, ok)
	}
}

func TestIdleQueryPreservesApplicationRoute(t *testing.T) {
	for name, source := range map[string]string{
		"deno":       `Deno.serve(()=>new Response("application"));`,
		"deno-await": `await Deno.serve(()=>new Response("application")).finished;`,
		"node":       `import http from "node:http";http.createServer((_req,res)=>res.end("application")).listen(8000);`,
		"legacy":     `const listener=Deno.listen({port:8000});for await(const conn of listener){(async()=>{for await(const event of Deno.serveHttp(conn))await event.respondWith(new Response("application"))})()}`,
	} {
		t.Run(name, func(t *testing.T) {
			m, root := fixtureManager(t, source, 2)
			w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			for !m.workerCanDrop(ctx, w) {
				if ctx.Err() != nil {
					t.Fatal("idle query did not bypass the application handler")
				}
				time.Sleep(10 * time.Millisecond)
			}
			r := httptest.NewRequest("GET", "http://application/_go-edge/idle", nil)
			out := httptest.NewRecorder()
			m.proxy(out, r, w, "")
			if out.Code != 200 || out.Body.String() != "application" {
				t.Fatalf("public route intercepted: %d %s", out.Code, out.Body.String())
			}
			if count := m.Cleanup(time.Second); count != 1 {
				t.Fatalf("serving module was not cleanup eligible: %d", count)
			}
		})
	}
}

func TestMemoryReclamationProtectsReservationsAndBackgroundWork(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 2)
	m.Config.Policy = "per_request"
	idle := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if r := pooledInvoke(t, m, idle); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	backgroundRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(backgroundRoot, "index.ts"), []byte(`Deno.serve(()=>{EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,5000)));return new Response("background")});`), 0600); err != nil {
		t.Fatal(err)
	}
	background := createTestWorker(t, m, WorkerOptions{ServicePath: backgroundRoot})
	if r := pooledInvoke(t, m, background); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	reserved := createTestWorker(t, m, WorkerOptions{ServicePath: backgroundRoot})
	hostRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostRoot, "index.ts"), []byte(poolCounterSource), 0600); err != nil {
		t.Fatal(err)
	}
	host := createTestWorker(t, m, WorkerOptions{ServicePath: hostRoot})
	if r := pooledInvoke(t, m, host); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	host.hostTasks.Add(1)
	defer host.hostTasks.Add(-1)
	read := func() (uint64, uint64, bool) { return 90, 100, true }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m.reclaimIdleWithReader(ctx, idle, 60, read)
	if idle.retired.Load() {
		t.Fatal("inference caller was retired")
	}
	m.reclaimIdleWithReader(ctx, nil, 60, read)
	if !idle.retired.Load() {
		t.Fatal("idle worker was not reclaimed")
	}
	for _, w := range []*Worker{background, reserved, host} {
		if w.retired.Load() {
			t.Fatal("protected worker was retired")
		}
	}
}

func TestHostMemoryReclaimThresholdThrottleAndCriticalPressure(t *testing.T) {
	m := &Manager{
		pressureGate: make(chan struct{}, 1),
		workers:      make(map[string]*Worker),
	}
	calls := 0
	m.hostMemoryReclaim = func() { calls++ }
	ctx := context.Background()

	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		return 60, 100, true
	})
	if calls != 0 {
		t.Fatalf("reclaimed at the target: %d calls", calls)
	}
	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		return 70, 100, true
	})
	if calls != 0 {
		t.Fatalf("reclaimed at the host threshold: %d calls", calls)
	}

	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		return 80, 100, true
	})
	if calls != 1 {
		t.Fatalf("initial pressure did not reclaim once: %d calls", calls)
	}
	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		return 80, 100, true
	})
	if calls != 1 {
		t.Fatalf("one-second throttle was ignored: %d calls", calls)
	}
	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		return 91, 100, true
	})
	if calls != 2 {
		t.Fatalf("critical pressure did not bypass throttle: %d calls", calls)
	}

	m.lastHostReclaim = time.Time{}
	reads := 0
	m.reclaimIdleWithReader(ctx, nil, 60, func() (uint64, uint64, bool) {
		reads++
		if reads < 3 {
			return 80, 100, true
		}
		return 40, 100, true
	})
	if calls != 3 || reads != 3 {
		t.Fatalf("post-reclaim pressure was not re-read: calls=%d reads=%d", calls, reads)
	}
}

func TestHostMemoryReclaimIsSerialized(t *testing.T) {
	m := &Manager{
		pressureGate: make(chan struct{}, 1),
		workers:      make(map[string]*Worker),
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	calls := 0
	m.hostMemoryReclaim = func() {
		calls++
		once.Do(func() { close(entered) })
		<-release
	}
	read := func() (uint64, uint64, bool) { return 80, 100, true }
	firstDone := make(chan struct{})
	go func() {
		m.reclaimIdleWithReader(context.Background(), nil, 60, read)
		close(firstDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first reclaim did not start")
	}
	secondDone := make(chan struct{})
	go func() {
		m.reclaimIdleWithReader(context.Background(), nil, 60, read)
		close(secondDone)
	}()
	select {
	case <-secondDone:
		t.Fatal("second reclaim bypassed the pressure gate")
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first reclaim did not finish")
	}
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("second pressure check did not finish")
	}
	if calls != 1 {
		t.Fatalf("serialized caller ignored the throttle: %d calls", calls)
	}
}
