package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTP1StreamsResponseBeforeUploadFinishes(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(req => new Response(req.body));`, 2)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.proxy(w, r, worker, "") }))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprint(conn, "POST /echo HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n")
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	first := make([]byte, 3)
	if _, err = io.ReadFull(response.Body, first); err != nil {
		t.Fatal(err)
	}
	if string(first) != "abc" {
		t.Fatalf("response before upload ended: %q", first)
	}
	fmt.Fprint(conn, "3\r\ndef\r\n0\r\n\r\n")
	rest, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "def" {
		t.Fatalf("remaining response: %q", rest)
	}
}

func TestRetiredAdmissionRespondsBeforeLargeUploadCompletes(t *testing.T) {
	worker := &Worker{ID: "retired", Kind: "user"}
	worker.retired.Store(true)
	manager := &Manager{
		workers:      map[string]*Worker{worker.ID: worker},
		controlToken: "test-control-token",
	}
	server := httptest.NewServer(http.HandlerFunc(manager.controlHandler))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", address.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn,
		"POST /workers/%s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\nContent-Length: %d\r\n\r\n",
		worker.ID, address.Host, authHeader, manager.controlToken, 2<<20,
	)
	if _, err = conn.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("typed admission response did not arrive before upload completion: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get(errorHeader) != "WorkerAlreadyRetired" {
		t.Fatalf("unexpected admission response: status=%d header=%q body=%s", response.StatusCode, response.Header.Get(errorHeader), body)
	}
	if !strings.Contains(string(body), `"name":"WorkerAlreadyRetired"`) {
		t.Fatalf("typed admission body missing: %s", body)
	}
}

func TestIdleDropTombstonePreservesTypedAdmissionForDestroyedWorker(t *testing.T) {
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		workers:             map[string]*Worker{},
		earlyDropTombstones: map[string]time.Time{},
		controlToken:        "test-control-token",
	}
	manager.mu.Lock()
	manager.rememberEarlyDropLocked("cleaned-up-worker", time.Now())
	manager.mu.Unlock()

	request := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://control.test/workers/"+id, nil)
		req.Header.Set(authHeader, manager.controlToken)
		response := httptest.NewRecorder()
		manager.controlHandler(response, req)
		return response
	}
	retired := request("cleaned-up-worker")
	if retired.Code != http.StatusServiceUnavailable || retired.Header().Get(errorHeader) != "WorkerAlreadyRetired" || !strings.Contains(retired.Body.String(), `"name":"WorkerAlreadyRetired"`) {
		t.Fatalf("destroyed idle-cleanup worker: status=%d header=%q body=%s", retired.Code, retired.Header().Get(errorHeader), retired.Body.String())
	}
	unknown := request("never-issued-worker")
	if unknown.Code != http.StatusServiceUnavailable || unknown.Header().Get(errorHeader) != "InvalidWorkerResponse" || !strings.Contains(unknown.Body.String(), `"name":"InvalidWorkerResponse"`) {
		t.Fatalf("unknown worker changed: status=%d header=%q body=%s", unknown.Code, unknown.Header().Get(errorHeader), unknown.Body.String())
	}
}

func TestRetiredWorkerTransportErrorPreservesRetryableAdmission(t *testing.T) {
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		workers:             map[string]*Worker{},
		earlyDropTombstones: map[string]time.Time{},
	}
	worker := &Worker{ID: "transport-retired-worker", Kind: "user"}
	worker.retired.Store(true)
	manager.mu.Lock()
	manager.rememberEarlyDropLocked(worker.ID, time.Now())
	manager.mu.Unlock()
	response := httptest.NewRecorder()
	manager.proxyError(response, worker, errors.New("use of closed network connection"))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get(errorHeader) != "WorkerAlreadyRetired" || !strings.Contains(response.Body.String(), `"name":"WorkerAlreadyRetired"`) {
		t.Fatalf("retired transport error was not retryable: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}
}

func TestRetiredWorkerExitKeepsInFlightRetryButNotAdmission(t *testing.T) {
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		workers:             map[string]*Worker{},
		earlyDropTombstones: map[string]time.Time{},
		controlToken:        "test-control-token",
	}
	worker := &Worker{ID: "exited-worker", Kind: "user"}
	worker.retired.Store(true)
	worker.exitedRetired.Store(true)

	inFlight := httptest.NewRecorder()
	manager.proxyError(inFlight, worker, errors.New("use of closed network connection"))
	if inFlight.Code != http.StatusServiceUnavailable || inFlight.Header().Get(errorHeader) != "WorkerAlreadyRetired" {
		t.Fatalf("request admitted before exit lost retryable admission: status=%d header=%q body=%s", inFlight.Code, inFlight.Header().Get(errorHeader), inFlight.Body.String())
	}

	// Native answers a fresh fetch to an exited soft-limit early-drop worker
	// with InvalidWorkerResponse; only idle cleanup keeps an ID tombstone.
	req := httptest.NewRequest(http.MethodGet, "http://control.test/workers/"+worker.ID, nil)
	req.Header.Set(authHeader, manager.controlToken)
	response := httptest.NewRecorder()
	manager.controlHandler(response, req)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get(errorHeader) != "InvalidWorkerResponse" || !strings.Contains(response.Body.String(), `"name":"InvalidWorkerResponse"`) {
		t.Fatalf("fresh fetch after normal exit: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}

	worker.hardStopped.Store(true)
	hard := httptest.NewRecorder()
	manager.proxyError(hard, worker, errors.New("use of closed network connection"))
	if hard.Header().Get(errorHeader) == "WorkerAlreadyRetired" {
		t.Fatalf("hard-stopped worker became retryable: status=%d body=%s", hard.Code, hard.Body.String())
	}
}

func TestTransportResetWaitsForRetiredWorkerPublication(t *testing.T) {
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		workers:             map[string]*Worker{},
		earlyDropTombstones: map[string]time.Time{},
	}
	worker := &Worker{ID: "resetting-worker", Kind: "user", done: make(chan struct{})}
	go func() {
		time.Sleep(10 * time.Millisecond)
		worker.retired.Store(true)
		worker.exitedRetired.Store(true)
		close(worker.done)
	}()

	response := httptest.NewRecorder()
	manager.proxyError(response, worker, errors.New("readfrom tcp: write: connection reset by peer"))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get(errorHeader) != "WorkerAlreadyRetired" || !strings.Contains(response.Body.String(), `"name":"WorkerAlreadyRetired"`) {
		t.Fatalf("transport reset did not wait for retired publication: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}
}

func TestLiveWorkerTransportResetIsNotReplayable(t *testing.T) {
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		earlyDropTombstones: map[string]time.Time{},
	}
	worker := &Worker{ID: "live-reset-worker", Kind: "user", done: make(chan struct{})}
	response := httptest.NewRecorder()
	manager.proxyError(response, worker, errors.New("readfrom tcp: write: connection reset by peer"))
	if response.Code != http.StatusBadGateway || response.Header().Get(errorHeader) != "WorkerRequestCancelled" || !strings.Contains(response.Body.String(), "connection reset by peer") {
		t.Fatalf("live worker reset was incorrectly replayable: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}
}

func TestIdleDropTombstonesExpireAndStayBounded(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	manager := &Manager{
		Config:              Config{RequestWait: 2 * time.Second},
		earlyDropTombstones: map[string]time.Time{},
	}
	manager.mu.Lock()
	for i := 0; i <= earlyDropTombstoneLimit; i++ {
		manager.rememberEarlyDropLocked(fmt.Sprintf("worker-%d", i), now)
	}
	if got := len(manager.earlyDropTombstones); got != earlyDropTombstoneLimit {
		t.Fatalf("tombstone cap: got %d want %d", got, earlyDropTombstoneLimit)
	}
	if manager.wasEarlyDroppedLocked("worker-0", now) {
		t.Fatal("oldest tombstone was not evicted at the fixed capacity")
	}
	if !manager.wasEarlyDroppedLocked(fmt.Sprintf("worker-%d", earlyDropTombstoneLimit), now) {
		t.Fatal("newest tombstone was evicted")
	}
	if manager.wasEarlyDroppedLocked(fmt.Sprintf("worker-%d", earlyDropTombstoneLimit), now.Add(2*time.Second)) {
		t.Fatal("expired tombstone still matched")
	}
	if got := len(manager.earlyDropTombstones); got != 0 {
		t.Fatalf("expired tombstones retained: %d", got)
	}
	manager.mu.Unlock()
}

func fixtureManager(t *testing.T, source string, max int) (*Manager, string) {
	t.Helper()
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required for real engine integration tests")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	c := Config{Deno: deno, StateDir: t.TempDir(), Policy: "per_worker", MaxParallelism: max, RequestWait: 5 * time.Second, GracefulExit: time.Second}
	m, err := NewManager(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		m.Close(ctx)
	})
	return m, root
}
func createTestWorker(t *testing.T, m *Manager, o WorkerOptions) *Worker {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w, e := m.Create(ctx, o)
	if e != nil {
		t.Fatal(e)
	}
	// Existing private-listener fixtures require HTTP readiness. Public Create
	// now returns at module boot; its earlier return has dedicated Docker cases.
	select {
	case <-w.addressReady:
	case <-w.done:
		t.Fatal("worker exited before HTTP readiness")
	case <-ctx.Done():
		t.Fatal("worker HTTP readiness timed out")
	}
	return w
}
func invokeTest(t *testing.T, m *Manager, w *Worker) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "http://original.example/test?x=1", nil)
	res := httptest.NewRecorder()
	m.proxy(res, req, w, "")
	return res
}

func TestUserWorkerCannotForgeControlErrorHeader(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("user-response", {status: 418, headers: {"x-go-edge-error": "WorkerAlreadyRetired", "x-user-canary": "preserved"}}));`, 2)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	response := invokeTest(t, m, worker)
	if response.Code != http.StatusTeapot || response.Body.String() != "user-response" {
		t.Fatalf("user response changed: %d %q", response.Code, response.Body.String())
	}
	if got := response.Header().Get(errorHeader); got != "" {
		t.Fatalf("user worker forged private control error header: %q", got)
	}
	if got := response.Header().Get("X-User-Canary"); got != "preserved" {
		t.Fatalf("ordinary user response header changed: %q", got)
	}
}

func TestConcurrentCreateUsesAvailableSlots(t *testing.T) {
	m, root := fixtureManager(t, `await new Promise(r=>setTimeout(r,200));Deno.serve(() => new Response("ok"));`, 2)
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			w, e := m.Create(ctx, WorkerOptions{ServicePath: root})
			if e != nil {
				errs <- e
				return
			}
			ids <- w.ID
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	for e := range errs {
		t.Error(e)
	}
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 2 {
		t.Fatalf("created %d processes for concurrent identical service", len(seen))
	}
}
func TestWorkerProtocolIsolationAndURL(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(req => Response.json({ url:req.url, token:req.headers.get("x-go-edge-token"), internal:req.headers.get("x-go-edge-url"), env:Deno.env.toObject() }));`, 2)
	t.Setenv("HOST_SECRET_MUST_NOT_LEAK", "secret")
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"VISIBLE", "value"}}})
	// Worker creation completes before user evaluation, as in native. A direct
	// private-listener probe must wait for HTTP readiness; normal forwarding does
	// this inside Manager.proxy.
	select {
	case <-w.addressReady:
	case <-w.done:
		t.Fatal("worker exited before HTTP readiness")
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP readiness timed out")
	}
	r, e := http.Get(w.Address)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatal("worker accepts unauthenticated direct requests")
	}
	r, e = http.Get(m.controlURL + "/metrics")
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatal("control API accepts unauthenticated requests")
	}
	got := invokeTest(t, m, w)
	want := `{"url":"http://original.example/test?x=1","token":null,"internal":null,"env":{"VISIBLE":"value"}}`
	if got.Code != 200 || got.Body.String() != want {
		t.Fatalf("response: %d %s", got.Code, got.Body.String())
	}
}
func TestWorkerFailureRecoveryAndCleanup(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("ok"));`, 1)
	one := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	two := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if one.ID != two.ID {
		t.Fatal("worker not reused")
	}
	if n := m.Cleanup(time.Second); n != 1 {
		t.Fatalf("cleanup: %d", n)
	}
	three := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if three.ID == one.ID {
		t.Fatal("retired worker was reused")
	}
	if got := invokeTest(t, m, three); got.Code != 200 {
		t.Fatal(got.Body.String())
	}
	m.mu.Lock()
	workers := len(m.workers)
	m.mu.Unlock()
	if workers > 2 {
		t.Fatalf("processes leaked: %d", workers)
	}
}

func TestIdleCleanupRetirementSurvivesProcessRemoval(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("ok"));`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if n := m.Cleanup(time.Second); n != 1 {
		t.Fatalf("cleanup: %d", n)
	}
	select {
	case <-worker.done:
	case <-time.After(3 * time.Second):
		t.Fatal("cleaned-up worker did not exit")
	}
	response := pooledInvoke(t, m, worker)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get(errorHeader) != "WorkerAlreadyRetired" || !strings.Contains(response.Body.String(), `"name":"WorkerAlreadyRetired"`) {
		t.Fatalf("fetch cleaned-up worker after removal: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}
}

func TestHardStopSupersedesIdleCleanupTombstone(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("ok"));`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if n := m.Cleanup(time.Second); n != 1 {
		t.Fatalf("cleanup: %d", n)
	}
	// A hard resource decision can arrive while the EarlyDrop shutdown is
	// still running. It must remove the compatibility tombstone regardless of
	// which stop request won stopOnce.
	m.stopWorker(worker, "CPUTime")
	select {
	case <-worker.done:
	case <-time.After(3 * time.Second):
		t.Fatal("hard-stopped worker did not exit")
	}
	response := pooledInvoke(t, m, worker)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get(errorHeader) != "InvalidWorkerResponse" || !strings.Contains(response.Body.String(), `"name":"InvalidWorkerResponse"`) {
		t.Fatalf("fetch hard-stopped worker after cleanup: status=%d header=%q body=%s", response.Code, response.Header().Get(errorHeader), response.Body.String())
	}
}
func TestAbortedCreationDoesNotPoisonService(t *testing.T) {
	m, root := fixtureManager(t, `await new Promise(r=>setTimeout(r, 150)); Deno.serve(() => new Response("ok"));`, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := m.Create(ctx, WorkerOptions{ServicePath: root}); err == nil {
		t.Fatal("timed-out boot succeeded")
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if got := invokeTest(t, m, w); got.Code != 200 {
		t.Fatal("service not recoverable")
	}
}
func TestInlineAndNativeESZIP(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("unused"));`, 4)
	code := `export default {fetch(){ return new Response("inline"); }};`
	w := createTestWorker(t, m, WorkerOptions{ServicePath: filepath.Join(root, "absent"), MaybeModuleCode: &code})
	if got := invokeTest(t, m, w); got.Body.String() != "inline" {
		t.Fatal(got.Body.String())
	}
	data, e := os.ReadFile("../eszip/testdata/native-hello.eszip")
	if e != nil {
		t.Fatal(e)
	}
	w = createTestWorker(t, m, WorkerOptions{MaybeEszip: data})
	if got := invokeTest(t, m, w); got.Body.String() != "Hello, World!" {
		t.Fatal(got.Body.String())
	}
}

func TestInlineImportMapDataURLWorker(t *testing.T) {
	m, root := fixtureManager(t, `import value from "alias"; Deno.serve(() => new Response(value));`, 2)
	if err := os.WriteFile(filepath.Join(root, "dep.ts"), []byte(`export default "inline-map";`), 0600); err != nil {
		t.Fatal(err)
	}
	mapJSON := `{"imports":{"alias":"./dep.ts"}}`
	importMap := "data:" + url.PathEscape(mapJSON) + "?" + url.QueryEscape(root)
	w := createTestWorker(t, m, WorkerOptions{
		ServicePath: root,
		Context:     map[string]any{"importMapPath": importMap},
	})
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != "inline-map" {
		t.Fatalf("inline import map response: %d %q", got.Code, got.Body.String())
	}
}

func TestNativeNPMESZIPWorker(t *testing.T) {
	for _, tc := range []struct{ file, want string }{{"native-npm.eszip", `{"duration":7200000}`}, {"native-npm-graph.eszip", `{"duration":7200000,"oldDuration":7200000,"namespace":"edge-graph"}`}} {
		t.Run(tc.file, func(t *testing.T) {
			m, _ := fixtureManager(t, "", 2)
			data, err := os.ReadFile("../eszip/testdata/" + tc.file)
			if err != nil {
				t.Fatal(err)
			}
			w := createTestWorker(t, m, WorkerOptions{MaybeEszip: data})
			if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != tc.want {
				t.Fatalf("npm ESZIP worker: %d %s", got.Code, got.Body.String())
			}
		})
	}
}
func TestStreamingDoesNotBuffer(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response(new ReadableStream({async start(c){c.enqueue(new TextEncoder().encode("first"));await new Promise(r=>setTimeout(r,200));c.enqueue(new TextEncoder().encode("last"));c.close()}})));`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { m.proxy(rw, r, w, "") }))
	defer s.Close()
	start := time.Now()
	r, e := http.Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	first := make([]byte, 5)
	if _, e = io.ReadFull(r.Body, first); e != nil {
		t.Fatal(e)
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Fatal("first chunk buffered")
	}
	rest, _ := io.ReadAll(r.Body)
	if string(first) != "first" || string(rest) != "last" {
		t.Fatal("body changed")
	}
}
func TestNodeHTTP(t *testing.T) {
	m, root := fixtureManager(t, `import http from "node:http"; http.createServer((req,res)=>res.end(req.url)).listen(8080);`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	r := invokeTest(t, m, w)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "/test?x=1") {
		t.Fatalf("node response %d %s", r.Code, r.Body.String())
	}
}

func TestResponseIdleTimeout(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response(new ReadableStream({async start(c){c.enqueue(new TextEncoder().encode("first"));await new Promise(r=>setTimeout(r,3000));c.enqueue(new TextEncoder().encode("late"));c.close()}})));`, 2)
	m.Config.UserIdle = 100 * time.Millisecond
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { m.proxy(rw, r, w, "") }))
	defer s.Close()
	begin := time.Now()
	r, e := http.Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	data, e := io.ReadAll(r.Body)
	if e != nil {
		t.Fatal(e)
	}
	if string(data) != "first" {
		t.Fatalf("unexpected partial body %q", data)
	}
	if time.Since(begin) > time.Second {
		t.Fatal("idle timeout did not interrupt read")
	}
}

func TestEnvironmentPermission(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{try{return new Response(Deno.env.get("SECRET"))}catch(e){return new Response(e.name)}});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"SECRET", "must-not-read"}}, Permissions: map[string]any{"allow_env": []any{}, "deny_env": []any{"SECRET"}}})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != "NotCapable" {
		t.Fatalf("environment denial bypassed: %d %s", r.Code, r.Body.String())
	}
}
