package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestCommonJSServiceDetectionPreservesESMCreateRequire(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"type":"module"}`), 0600); err != nil {
		t.Fatal(err)
	}
	esm := filepath.Join(root, "index.ts")
	if err := os.WriteFile(esm, []byte(`import {createRequire} from "node:module"; const require=createRequire(import.meta.url); require("./data.json");`), 0600); err != nil {
		t.Fatal(err)
	}
	if commonJSService(root, esm) {
		t.Fatal("TypeScript ESM createRequire graph was classified as CommonJS")
	}
	cjs := filepath.Join(root, "index.js")
	if err := os.WriteFile(cjs, []byte(`const value=require("./value.mjs"); module.exports=value;`), 0600); err != nil {
		t.Fatal(err)
	}
	if commonJSService(root, cjs) {
		t.Fatal("JavaScript require graph without a CommonJS package boundary was classified as CommonJS")
	}
	if !commonJSService(root, filepath.Join(root, "index.cjs")) {
		t.Fatal(".cjs entrypoint was not classified as CommonJS")
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"type":"commonjs"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !commonJSService(root, cjs) {
		t.Fatal("JavaScript require graph inside a CommonJS package was not classified as CommonJS")
	}
}

func TestCompiledTemplateReuseIsolatesWorkers(t *testing.T) {
	m, root := fixtureManager(t, `import {createRequire} from "node:module";
const require=createRequire(import.meta.url);let count=0;
Deno.serve(async()=>{let previous;try{previous=await Deno.readTextFile("/tmp/data.json")}catch{previous="missing"}
 const value=Deno.env.get("VALUE");await Deno.writeTextFile("/tmp/data.json",JSON.stringify(value));
 let cross="denied";try{require(Deno.env.get("OTHER")??"/missing");cross="allowed"}catch{}
 return Response.json({count:++count,previous,value,cross,path:await Deno.realPath("/tmp/data.json")})});`, 2)
	call := func(w *Worker) map[string]any {
		r := invokeTest(t, m, w)
		var data map[string]any
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &data) != nil {
			t.Fatalf("worker state: %d %s", r.Code, r.Body.String())
		}
		return data
	}
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"VALUE", "first"}}})
	a := call(first)
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true, EnvVars: [][2]string{{"VALUE", "second"}, {"OTHER", a["path"].(string)}}})
	b := call(second)
	again := call(first)
	if a["count"] != float64(1) || b["count"] != float64(1) || again["count"] != float64(2) || a["previous"] != "missing" || b["previous"] != "missing" || again["previous"] != `"first"` || b["value"] != "second" || b["cross"] != "denied" || a["path"] == b["path"] {
		t.Fatalf("shared worker state: %v %v %v", a, b, again)
	}
	one, _ := os.Stat(first.cmd.Path)
	two, _ := os.Stat(second.cmd.Path)
	if one == nil || two == nil || !os.SameFile(one, two) {
		t.Fatal("compiled template was not reused")
	}
	m.compiledCache.mu.Lock()
	builds, hits := m.compiledCache.builds, m.compiledCache.hits
	m.compiledCache.mu.Unlock()
	if builds != 1 || hits != 1 {
		t.Fatalf("cache usage: builds=%d hits=%d", builds, hits)
	}
}

func TestCompiledTemplateReuseKeepsS3HostsPerWorker(t *testing.T) {
	endpoint := func(accessKey, value string) *httptest.Server {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/bucket/value" || !strings.Contains(
				r.Header.Get("Authorization"), "Credential="+accessKey+"/",
			) {
				http.Error(w, "wrong endpoint or credential", http.StatusForbidden)
				return
			}
			switch r.Method {
			case http.MethodHead:
				w.Header().Set("Content-Length", fmt.Sprint(len(value)))
				w.Header().Set("ETag", `"cache-isolation"`)
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				_, _ = w.Write([]byte(value))
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		t.Cleanup(server.Close)
		return server
	}
	firstEndpoint := endpoint("first", "first-value")
	secondEndpoint := endpoint("second", "second-value")
	m, root := fixtureManager(t, `Deno.serve(async()=>new Response(await Deno.readTextFile("/s3/bucket/value")));`, 2)
	options := func(endpoint, key string) WorkerOptions {
		return WorkerOptions{ServicePath: root, ForceCreate: true, S3FSConfig: map[string]any{
			"endpointUrl": endpoint, "region": "us-east-1", "forcePathStyle": true,
			"credentials": map[string]any{"accessKeyId": key, "secretAccessKey": "secret"},
		}}
	}
	first := createTestWorker(t, m, options(firstEndpoint.URL, "first"))
	second := createTestWorker(t, m, options(secondEndpoint.URL, "second"))
	if first.s3 == nil || second.s3 == nil || first.s3 == second.s3 {
		t.Fatal("S3 host state was not isolated per worker")
	}
	one, _ := os.Stat(first.cmd.Path)
	two, _ := os.Stat(second.cmd.Path)
	if one == nil || two == nil || !os.SameFile(one, two) {
		t.Fatal("S3 configuration defeated compiled template reuse")
	}
	for worker, want := range map[*Worker]string{first: "first-value", second: "second-value"} {
		if got := invokeTest(t, m, worker); got.Code != 200 || got.Body.String() != want {
			t.Fatalf("S3-configured cached worker: %d %s want %s", got.Code, got.Body.String(), want)
		}
	}
	m.compiledCache.mu.Lock()
	builds, hits := m.compiledCache.builds, m.compiledCache.hits
	m.compiledCache.mu.Unlock()
	if builds != 1 || hits != 1 {
		t.Fatalf("S3 cache usage: builds=%d hits=%d", builds, hits)
	}
}

func TestCompiledCacheInvalidatesContentAndHonorsReload(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>Response.json((await import("./value.json",{with:{type:"json"}})).default));`, 4)
	path := filepath.Join(root, "value.json")
	if err := os.WriteFile(path, []byte(`{"value":"one"}`), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if err := os.WriteFile(path, []byte(`{"value":"two"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	for w, want := range map[*Worker]string{first: `{"value":"one"}`, second: `{"value":"two"}`} {
		if got := invokeTest(t, m, w); got.Body.String() != want {
			t.Fatalf("source snapshot: %s", got.Body.String())
		}
	}
	third := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true, NoModuleCache: true})
	one, _ := os.Stat(second.cmd.Path)
	two, _ := os.Stat(third.cmd.Path)
	if one == nil || two == nil || os.SameFile(one, two) {
		t.Fatal("noModuleCache reused a compiled template")
	}
	m.Config.DisableModuleCache = true
	fourth := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true})
	four, _ := os.Stat(fourth.cmd.Path)
	if four == nil || os.SameFile(one, four) {
		t.Fatal("disable-module-cache reused a compiled template")
	}
	m.compiledCache.mu.Lock()
	builds, hits := m.compiledCache.builds, m.compiledCache.hits
	m.compiledCache.mu.Unlock()
	if builds != 2 || hits != 0 {
		t.Fatalf("content/reload cache counts: %d %d", builds, hits)
	}
}

func TestCompiledCacheCoalescesForcedWorkers(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ready"));`, 4)
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := m.Create(ctx, WorkerOptions{ServicePath: root, ForceCreate: true}); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	m.compiledCache.mu.Lock()
	defer m.compiledCache.mu.Unlock()
	if m.compiledCache.builds != 1 || m.compiledCache.hits != 3 {
		t.Fatalf("concurrent cache use: builds=%d hits=%d", m.compiledCache.builds, m.compiledCache.hits)
	}
}

func TestCompiledTemplateSurvivesProducerRetirement(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>new Response("ready"));`, 2)
	first := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	m.stopWorker(first, "TerminationRequested")
	<-first.done
	m.wg.Wait()
	if _, err := os.Stat(first.Dir); !os.IsNotExist(err) {
		t.Fatalf("producer directory remains: %v", err)
	}
	second := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if got := invokeTest(t, m, second); got.Code != 200 || got.Body.String() != "ready" {
		t.Fatalf("retired producer template: %d %s", got.Code, got.Body.String())
	}
	m.compiledCache.mu.Lock()
	hits := m.compiledCache.hits
	m.compiledCache.mu.Unlock()
	if hits != 1 {
		t.Fatal("retired producer template was not reused")
	}
	third := createTestWorker(t, m, WorkerOptions{ServicePath: root, ForceCreate: true, Permissions: map[string]any{"allow_env": []any{}}})
	a, _ := os.Stat(second.cmd.Path)
	b, _ := os.Stat(third.cmd.Path)
	if a == nil || b == nil || os.SameFile(a, b) {
		t.Fatal("explicit permissions reused a default-permission image")
	}
}

func TestCompiledCacheEvictionKeepsLeasedImage(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.js")
	if err := os.WriteFile(source, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("fingerprint failed")
	}
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	os.WriteFile(a, []byte("first-image"), 0500)
	os.WriteFile(b, []byte("second-image"), 0500)
	var cache compiledCache
	cache.add("first", a, root, sources, 1)
	leased, ok := cache.link("first", t.TempDir())
	if !ok {
		t.Fatal("lease failed")
	}
	cache.add("second", b, root, sources, 1)
	if len(cache.entries) != 1 {
		t.Fatal("cache capacity exceeded")
	}
	if _, err := os.Stat(filepath.Join(root, "compiled-cache", "first")); !os.IsNotExist(err) {
		t.Fatalf("old cache image remains: %v", err)
	}
	data, err := os.ReadFile(leased)
	if err != nil || string(data) != "first-image" {
		t.Fatalf("leased image lost: %q %v", data, err)
	}
	os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"type":"module"}`), 0600)
	if sameCompiledSources(sources) {
		t.Fatal("new configuration did not invalidate the snapshot")
	}
}

func TestCompiledCacheWaitCanBeCancelled(t *testing.T) {
	var cache compiledCache
	_, finish, err := cache.begin(context.Background(), "pending", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := cache.begin(ctx, "pending", t.TempDir()); err != context.Canceled {
		t.Fatalf("cancelled cache wait: %v", err)
	}
}

func TestCompiledCacheSingleflightPublishesOneBuild(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.ts")
	if err := os.WriteFile(source, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("source snapshot failed")
	}
	output := filepath.Join(root, "edge-worker")
	if err := os.WriteFile(output, []byte("compiled-image"), 0500); err != nil {
		t.Fatal(err)
	}

	var cache compiledCache
	got, finish, err := cache.begin(context.Background(), "same-key", t.TempDir())
	if err != nil || got != "" || finish == nil {
		t.Fatalf("first builder: output=%q finish=%v err=%v", got, finish != nil, err)
	}
	type result struct {
		output string
		err    error
	}
	waiter := make(chan result, 1)
	waiterDir := t.TempDir()
	go func() {
		path, _, err := cache.begin(context.Background(), "same-key", waiterDir)
		waiter <- result{path, err}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		cache.mu.Lock()
		pending := len(cache.pending)
		cache.mu.Unlock()
		if pending == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("same-key build was not published as pending")
		}
		time.Sleep(time.Millisecond)
	}
	cache.mu.Lock()
	cache.add("same-key", output, root, sources, 16)
	cache.mu.Unlock()
	finish()
	waitResult := <-waiter
	if waitResult.err != nil || waitResult.output != filepath.Join(waiterDir, "edge-worker") {
		t.Fatalf("cache waiter: output=%q err=%v", waitResult.output, waitResult.err)
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.entries) != 1 || len(cache.pending) != 0 || cache.builds != 1 || cache.hits != 1 || cache.bytes != int64(len("compiled-image")) {
		t.Fatalf("singleflight accounting: entries=%d pending=%d builds=%d hits=%d bytes=%d", len(cache.entries), len(cache.pending), cache.builds, cache.hits, cache.bytes)
	}
}

func TestCompiledCacheByteCapAndInvalidationAccounting(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.ts")
	if err := os.WriteFile(source, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("source snapshot failed")
	}
	sparse := func(name string, size int64) string {
		path := filepath.Join(root, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
		if err != nil {
			t.Fatal(err)
		}
		if err = file.Truncate(size); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err = file.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}

	var cache compiledCache
	firstSize, secondSize := int64(500<<20), int64(300<<20)
	cache.add("first", sparse("first-image", firstSize), root, sources, 16)
	if len(cache.entries) != 1 || cache.bytes != firstSize {
		t.Fatalf("first byte accounting: entries=%d bytes=%d", len(cache.entries), cache.bytes)
	}
	cache.add("second", sparse("second-image", secondSize), root, sources, 16)
	if len(cache.entries) != 1 || cache.entries["second"].size != secondSize || cache.bytes != secondSize {
		t.Fatalf("byte-cap eviction: entries=%v bytes=%d", cache.entries, cache.bytes)
	}
	if _, err := os.Stat(filepath.Join(root, "compiled-cache", "first")); !os.IsNotExist(err) {
		t.Fatalf("byte-evicted image remains: %v", err)
	}
	builds := cache.builds
	cache.add("oversize", sparse("oversize-image", compiledCacheMaxBytes+1), root, sources, 16)
	if len(cache.entries) != 1 || cache.bytes != secondSize || cache.builds != builds {
		t.Fatalf("oversize entry was cached: entries=%d bytes=%d builds=%d", len(cache.entries), cache.bytes, cache.builds)
	}
	if _, err := os.Stat(filepath.Join(root, "compiled-cache", "oversize")); !os.IsNotExist(err) {
		t.Fatalf("oversize cache link exists: %v", err)
	}

	if err := os.WriteFile(source, []byte("export default 2"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.link("second", t.TempDir()); ok {
		t.Fatal("changed source reused a compiled image")
	}
	if len(cache.entries) != 0 || cache.bytes != 0 {
		t.Fatalf("source invalidation accounting: entries=%d bytes=%d", len(cache.entries), cache.bytes)
	}

	newSources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("updated source snapshot failed")
	}
	cache.add("missing", sparse("missing-image", 4096), root, newSources, 16)
	entry := cache.entries["missing"]
	if err := os.Remove(entry.path); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.link("missing", t.TempDir()); ok {
		t.Fatal("missing cached executable was reused")
	}
	if len(cache.entries) != 0 || cache.bytes != 0 {
		t.Fatalf("missing executable accounting: entries=%d bytes=%d", len(cache.entries), cache.bytes)
	}
}

func TestCompileWorkerSerializesDifferentGraphsAndCancelsWaiter(t *testing.T) {
	state := t.TempDir()
	deno := filepath.Join(state, "fake-deno")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
base=%q
case "${1:-}" in
info)
  printf 'info\n' >> "$base/info-calls"
  printf '{"modules":[],"npmPackages":{}}'
  ;;
compile)
  output=
  for arg in "$@"; do
    case "$arg" in --output=*) output=${arg#--output=} ;; esac
  done
  if ! /bin/mkdir "$base/compile-active" 2>/dev/null; then
    : > "$base/concurrent-compile"
    exit 91
  fi
  trap '/bin/rmdir "$base/compile-active" 2>/dev/null || true' EXIT
  printf 'started\n' >> "$base/compile-starts"
  while [ ! -f "$base/release-compile" ]; do /bin/sleep 0.01; done
  printf '#!/bin/sh\n' > "$output"
  /bin/chmod 0500 "$output"
  ;;
*) exit 92 ;;
esac
`, state)
	if err := os.WriteFile(deno, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	bootstrap := filepath.Join(state, "bootstrap.js")
	for _, path := range []string{bootstrap, filepath.Join(state, "s3-worker.js")} {
		if err := os.WriteFile(path, []byte("export {};"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manager{Config: Config{Deno: deno, MaxParallelism: 4}, stateDir: state, bootstrap: bootstrap}
	type graph struct{ dir, root, entry string }
	makeGraph := func(name string) graph {
		root := filepath.Join(state, "root-"+name)
		dir := filepath.Join(state, "worker-"+name)
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		entry := filepath.Join(root, "index.ts")
		if err := os.WriteFile(entry, []byte("export default "+name), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "engine-import-map.json"), []byte(`{"imports":{},"scopes":{}}`), 0600); err != nil {
			t.Fatal(err)
		}
		return graph{dir, root, entry}
	}
	first, second, third := makeGraph("first"), makeGraph("second"), makeGraph("third")
	compile := func(ctx context.Context, g graph) error {
		_, compiled, err := m.compileWorker(ctx, g.dir, g.root, g.entry, g.entry, []string{"run", g.entry}, false, false)
		if err == nil && !compiled {
			return fmt.Errorf("graph was not compiled")
		}
		return err
	}
	countLines := func(path string) int {
		file, err := os.Open(path)
		if err != nil {
			return 0
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		count := 0
		for scanner.Scan() {
			count++
		}
		return count
	}
	waitLines := func(path string, count int) {
		deadline := time.Now().Add(3 * time.Second)
		for countLines(path) < count {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %d lines in %s (got %d)", count, path, countLines(path))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	firstResult := make(chan error, 1)
	go func() { firstResult <- compile(context.Background(), first) }()
	waitLines(filepath.Join(state, "compile-starts"), 1)

	waitCtx, cancel := context.WithCancel(context.Background())
	secondResult := make(chan error, 1)
	go func() { secondResult <- compile(waitCtx, second) }()
	// Each graph runs three resolver commands before waiting for the global
	// compiler slot. Reaching six proves the second graph is at that boundary.
	waitLines(filepath.Join(state, "info-calls"), 6)
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.compileMu.Lock()
		waiters := m.compileWaiters
		m.compileMu.Unlock()
		if waiters == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second graph did not reach the occupied compiler slot")
		}
		time.Sleep(time.Millisecond)
	}
	if got := countLines(filepath.Join(state, "compile-starts")); got != 1 {
		t.Fatalf("different graph entered compiler concurrently: starts=%d", got)
	}
	cancel()
	if err := <-secondResult; err != context.Canceled {
		t.Fatalf("cancelled compile-slot waiter: %v", err)
	}
	if err := os.WriteFile(filepath.Join(state, "release-compile"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-firstResult; err != nil {
		t.Fatal(err)
	}
	if err := compile(context.Background(), third); err != nil {
		t.Fatal(err)
	}
	if got := countLines(filepath.Join(state, "compile-starts")); got != 2 {
		t.Fatalf("sequential compiler starts=%d want 2", got)
	}
	if _, err := os.Stat(filepath.Join(state, "concurrent-compile")); !os.IsNotExist(err) {
		t.Fatalf("fake compiler observed concurrency: %v", err)
	}
	metrics := m.compiledMetrics()
	if metrics.ActiveCompiles != 0 || metrics.MaxActiveCompiles != 1 {
		t.Fatalf("compile concurrency metrics: active=%d max=%d", metrics.ActiveCompiles, metrics.MaxActiveCompiles)
	}
}

func TestCompileWorkerDependencySetDriftDoesNotPublishCache(t *testing.T) {
	for _, mode := range []string{"after-initial-info", "during-compile"} {
		t.Run(mode, func(t *testing.T) {
			state := t.TempDir()
			root := filepath.Join(state, "service")
			if err := os.MkdirAll(root, 0700); err != nil {
				t.Fatal(err)
			}
			bootstrap := filepath.Join(state, "bootstrap.js")
			s3Worker := filepath.Join(state, "s3-worker.js")
			entry := filepath.Join(root, "index.ts")
			dependency := filepath.Join(root, "dependency.ts")
			changedEntry := filepath.Join(state, "changed-entry.ts")
			for path, contents := range map[string]string{
				bootstrap:    "export {};",
				s3Worker:     "export {};",
				entry:        `import "./dependency.ts"; export default 1;`,
				dependency:   "export default 1;",
				changedEntry: "export default 2;",
			} {
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			fileSpecifier := func(path string) string {
				return "file://" + filepath.ToSlash(path)
			}
			writeGraph := func(name string, paths []string) {
				modules := make([]map[string]string, 0, len(paths))
				for _, path := range paths {
					modules = append(modules, map[string]string{"specifier": fileSpecifier(path)})
				}
				data, err := json.Marshal(map[string]any{"modules": modules, "npmPackages": map[string]any{}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(state, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeGraph("graph-before.json", []string{bootstrap, entry, s3Worker, dependency})
			writeGraph("graph-after.json", []string{bootstrap, entry, s3Worker})

			deno := filepath.Join(state, "fake-deno")
			script := fmt.Sprintf(`#!/bin/sh
set -eu
base=%q
mode=%q
entry=%q
changed=%q
case "${1:-}" in
info)
  count=0
  if [ -f "$base/info-count" ]; then count=$(/bin/cat "$base/info-count"); fi
  count=$((count + 1))
  printf '%%s\n' "$count" > "$base/info-count"
  if [ "$count" -le 3 ]; then
    /bin/cat "$base/graph-before.json"
    if [ "$count" -eq 3 ] && [ "$mode" = after-initial-info ]; then
      /bin/cp "$changed" "$entry"
    fi
  else
    /bin/cat "$base/graph-after.json"
  fi
  ;;
compile)
  count=0
  if [ -f "$base/compile-count" ]; then count=$(/bin/cat "$base/compile-count"); fi
  count=$((count + 1))
  printf '%%s\n' "$count" > "$base/compile-count"
  output=
  for arg in "$@"; do
    case "$arg" in --output=*) output=${arg#--output=} ;; esac
  done
  if [ "$count" -eq 1 ] && [ "$mode" = during-compile ]; then
    /bin/cp "$changed" "$entry"
  fi
  printf '#!/bin/sh\n' > "$output"
  /bin/chmod 0500 "$output"
  ;;
*) exit 92 ;;
esac
`, state, mode, entry, changedEntry)
			if err := os.WriteFile(deno, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			m := &Manager{Config: Config{Deno: deno, MaxParallelism: 4}, stateDir: state, bootstrap: bootstrap}
			newWorkerDir := func() string {
				dir, err := os.MkdirTemp(state, "worker-")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "engine-import-map.json"), []byte(`{"imports":{},"scopes":{}}`), 0600); err != nil {
					t.Fatal(err)
				}
				return dir
			}
			compile := func(dir string) {
				output, compiled, err := m.compileWorker(context.Background(), dir, root, entry, entry, []string{"run", entry}, false, true)
				if err != nil || !compiled || output != filepath.Join(dir, "edge-worker") {
					t.Fatalf("compile output=%q compiled=%v err=%v", output, compiled, err)
				}
			}
			readCount := func(name string) string {
				data, err := os.ReadFile(filepath.Join(state, name))
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(data))
			}

			compile(newWorkerDir())
			m.compiledCache.mu.Lock()
			entries, pending := len(m.compiledCache.entries), len(m.compiledCache.pending)
			builds, hits, bytes := m.compiledCache.builds, m.compiledCache.hits, m.compiledCache.bytes
			m.compiledCache.mu.Unlock()
			if entries != 0 || pending != 0 || builds != 0 || hits != 0 || bytes != 0 {
				t.Fatalf("drifted graph was published: entries=%d pending=%d builds=%d hits=%d bytes=%d", entries, pending, builds, hits, bytes)
			}
			if count := readCount("compile-count"); count != "1" {
				t.Fatalf("first compile count=%s", count)
			}

			// A fresh preparation must compile again. If the first image escaped
			// into the cache this call would be a hard-link hit instead.
			compile(newWorkerDir())
			if count := readCount("compile-count"); count != "2" {
				t.Fatalf("drifted image was reused: compile count=%s", count)
			}
		})
	}
}

func TestCompileWorkerCacheHitDoesNotAcquireCompileSlot(t *testing.T) {
	state := t.TempDir()
	root := filepath.Join(state, "service")
	dir := filepath.Join(state, "worker")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(root, "index.ts")
	if err := os.WriteFile(entry, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "engine-import-map.json"), []byte(`{"imports":{},"scopes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"run", entry}
	key := compiledKey(dir, root, entry, args)
	if key == "" {
		t.Fatal("compiled key was empty")
	}
	sources, ok := snapshotCompiledSources([]string{entry})
	if !ok {
		t.Fatal("source snapshot failed")
	}
	template := filepath.Join(state, "template")
	if err := os.WriteFile(template, []byte("cached executable"), 0500); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Config: Config{Deno: filepath.Join(state, "must-not-run"), MaxParallelism: 4}, stateDir: state, bootstrap: filepath.Join(state, "bootstrap.js")}
	m.compiledCache.mu.Lock()
	m.compiledCache.add(key, template, state, sources, 16)
	m.compiledCache.mu.Unlock()
	release, err := m.acquireCompile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	output, compiled, err := m.compileWorker(ctx, dir, root, entry, entry, args, false, true)
	if err != nil || !compiled || output != filepath.Join(dir, "edge-worker") {
		t.Fatalf("cache hit behind occupied compile slot: output=%q compiled=%v err=%v", output, compiled, err)
	}
	m.compiledCache.mu.Lock()
	hits := m.compiledCache.hits
	m.compiledCache.mu.Unlock()
	if hits != 1 {
		t.Fatalf("cache hits=%d want 1", hits)
	}
	metrics := m.compiledMetrics()
	if metrics.ActiveCompiles != 1 || metrics.MaxActiveCompiles != 1 {
		t.Fatalf("cache hit changed compile slot metrics: active=%d max=%d", metrics.ActiveCompiles, metrics.MaxActiveCompiles)
	}
}

func TestCompiledCacheMetricsSchemaAndValues(t *testing.T) {
	m := &Manager{}
	release, err := m.acquireCompile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m.metrics())
	if err != nil {
		release()
		t.Fatal(err)
	}
	release()
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		t.Fatal(err)
	}
	cache, ok := object["compiledCache"].(map[string]any)
	if !ok {
		t.Fatalf("compiledCache is not an object: %T", object["compiledCache"])
	}
	want := map[string]int64{
		"entries": 0, "pending": 0, "bytes": 0, "maxBytes": compiledCacheMaxBytes,
		"hits": 0, "builds": 0, "activeCompiles": 1, "maxActiveCompiles": 1,
	}
	if len(cache) != len(want) {
		t.Fatalf("compiledCache keys: got=%v want=%v", cache, want)
	}
	for key, expected := range want {
		number, ok := cache[key].(json.Number)
		if !ok {
			t.Fatalf("compiledCache.%s type=%T want JSON integer", key, cache[key])
		}
		value, err := number.Int64()
		if err != nil || value != expected || value < 0 {
			t.Fatalf("compiledCache.%s=%q (%v), want %d", key, number, err, expected)
		}
	}
	after := m.compiledMetrics()
	if after.ActiveCompiles != 0 || after.MaxActiveCompiles != 1 {
		t.Fatalf("released metrics: active=%d max=%d", after.ActiveCompiles, after.MaxActiveCompiles)
	}
}

func TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "regular.ts")
	if err := os.WriteFile(regular, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "linked.ts")
	if err := os.Symlink(regular, linked); err != nil {
		t.Fatal(err)
	}
	state, ok := sourceState(linked)
	if !ok || !state.Exists || state.RealPath != regular || state.Size != int64(len("export default 1")) {
		t.Fatalf("regular source symlink: %+v ok=%v", state, ok)
	}

	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	fifoLink := filepath.Join(root, "fifo-link")
	if err := os.Symlink(fifo, fifoLink); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	for name, path := range map[string]string{
		"fifo": fifo, "symlink-to-fifo": fifoLink, "socket": socket, "device": "/dev/null",
	} {
		t.Run(name, func(t *testing.T) {
			finished := make(chan bool, 1)
			go func() {
				_, valid := sourceStateContext(context.Background(), path)
				finished <- valid
			}()
			select {
			case valid := <-finished:
				if valid {
					t.Fatalf("accepted special source %s", path)
				}
			case <-time.After(time.Second):
				t.Fatalf("special source open blocked: %s", path)
			}
		})
	}
}

func TestCompiledSourceFinalSymlinkRaceDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "regular.ts")
	if err := os.WriteFile(regular, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target.ts")
	if err := os.Link(regular, target); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "source.ts")
	if err := os.Symlink(target, source); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	togglerDone := make(chan struct{})
	go func() {
		defer close(togglerDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			next := filepath.Join(root, fmt.Sprintf("next-%d", i&1))
			_ = os.Remove(next)
			var err error
			if i&1 == 0 {
				err = os.Link(regular, next)
			} else {
				err = os.Symlink(fifo, next)
			}
			if err == nil {
				_ = os.Rename(next, target)
			}
		}
	}()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 0; i < 256; i++ {
			_, _ = sourceStateContext(context.Background(), source)
		}
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		close(stop)
		<-togglerDone
		t.Fatal("source open blocked during final symlink replacement")
	}
	close(stop)
	<-togglerDone
}

func TestCompiledCacheFIFOInvalidationDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.ts")
	if err := os.WriteFile(source, []byte("export default 1"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("source snapshot failed")
	}
	output := filepath.Join(root, "image")
	if err := os.WriteFile(output, []byte("image"), 0500); err != nil {
		t.Fatal(err)
	}
	var cache compiledCache
	cache.mu.Lock()
	cache.add("key", output, root, sources, 1)
	cache.mu.Unlock()
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(source, 0600); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, finish, err := cache.begin(context.Background(), "key", t.TempDir())
		if finish != nil {
			finish()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO invalidation blocked cache lookup")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.entries) != 0 || len(cache.pending) != 0 || cache.bytes != 0 {
		t.Fatalf("FIFO invalidation accounting: entries=%d pending=%d bytes=%d", len(cache.entries), len(cache.pending), cache.bytes)
	}
}

func TestCompiledCacheSlowValidationDoesNotBlockMetricsOrOtherKeys(t *testing.T) {
	root := t.TempDir()
	makeEntry := func(cache *compiledCache, key string) string {
		source := filepath.Join(root, key+".ts")
		if err := os.WriteFile(source, []byte("export default "+key), 0600); err != nil {
			t.Fatal(err)
		}
		sources, ok := snapshotCompiledSources([]string{source})
		if !ok {
			t.Fatal("source snapshot failed")
		}
		output := filepath.Join(root, key+"-image")
		if err := os.WriteFile(output, []byte(key+"-image"), 0500); err != nil {
			t.Fatal(err)
		}
		cache.mu.Lock()
		cache.add(key, output, root, sources, 16)
		cache.mu.Unlock()
		return source
	}

	m := &Manager{}
	slowSource := makeEntry(&m.compiledCache, "slow")
	_ = makeEntry(&m.compiledCache, "fast")
	started := make(chan struct{})
	var startedOnce sync.Once
	m.compiledCache.mu.Lock()
	m.compiledCache.validateSources = func(ctx context.Context, sources map[string]compiledSource) bool {
		if _, slow := sources[slowSource]; slow {
			startedOnce.Do(func() { close(started) })
			<-ctx.Done()
			return false
		}
		return sameCompiledSourcesContext(ctx, sources)
	}
	m.compiledCache.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	slowResult := make(chan error, 1)
	go func() {
		_, _, err := m.compiledCache.begin(ctx, "slow", t.TempDir())
		slowResult <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("slow validation did not start")
	}

	metricsResult := make(chan compiledCacheMetrics, 1)
	go func() { metricsResult <- m.compiledMetrics() }()
	select {
	case metrics := <-metricsResult:
		if metrics.Entries != 2 || metrics.Bytes <= 0 {
			t.Fatalf("metrics during validation: %+v", metrics)
		}
	case <-time.After(time.Second):
		t.Fatal("metrics waited behind source validation")
	}

	fastCtx, fastCancel := context.WithTimeout(context.Background(), time.Second)
	defer fastCancel()
	fastOutput, finish, err := m.compiledCache.begin(fastCtx, "fast", t.TempDir())
	if err != nil || finish != nil || fastOutput == "" {
		t.Fatalf("different-key hit behind slow validation: output=%q finish=%v err=%v", fastOutput, finish != nil, err)
	}

	cancel()
	select {
	case err := <-slowResult:
		if err != context.Canceled {
			t.Fatalf("cancelled validation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("slow validation ignored cancellation")
	}
}

func TestCompiledCacheValidationCannotRemoveReplacementEntry(t *testing.T) {
	root := t.TempDir()
	makeSource := func(name string) (string, map[string]compiledSource) {
		path := filepath.Join(root, name+".ts")
		if err := os.WriteFile(path, []byte("export default "+name), 0600); err != nil {
			t.Fatal(err)
		}
		sources, ok := snapshotCompiledSources([]string{path})
		if !ok {
			t.Fatal("source snapshot failed")
		}
		return path, sources
	}
	oldSource, oldSources := makeSource("old")
	_, newSources := makeSource("new")
	oldOutput, newOutput := filepath.Join(root, "old-image"), filepath.Join(root, "new-image")
	if err := os.WriteFile(oldOutput, []byte("old-image"), 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newOutput, []byte("new-image"), 0500); err != nil {
		t.Fatal(err)
	}

	var cache compiledCache
	cache.mu.Lock()
	cache.add("key", oldOutput, root, oldSources, 1)
	cache.mu.Unlock()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	cache.mu.Lock()
	cache.validateSources = func(ctx context.Context, sources map[string]compiledSource) bool {
		if _, old := sources[oldSource]; old {
			once.Do(func() { close(started) })
			select {
			case <-release:
				return true
			case <-ctx.Done():
				return false
			}
		}
		return sameCompiledSourcesContext(ctx, sources)
	}
	cache.mu.Unlock()

	type lookup struct {
		output string
		err    error
	}
	result := make(chan lookup, 1)
	destination := t.TempDir()
	go func() {
		output, _, err := cache.begin(context.Background(), "key", destination)
		result <- lookup{output, err}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("old entry validation did not start")
	}

	cache.mu.Lock()
	cache.remove("key")
	cache.add("key", newOutput, root, newSources, 1)
	replacement := cache.entries["key"]
	cache.mu.Unlock()
	close(release)

	select {
	case got := <-result:
		if got.err != nil || got.output != filepath.Join(destination, "edge-worker") {
			t.Fatalf("replacement lookup: output=%q err=%v", got.output, got.err)
		}
		data, err := os.ReadFile(got.output)
		if err != nil || string(data) != "new-image" {
			t.Fatalf("replacement lease: %q %v", data, err)
		}
	case <-time.After(time.Second):
		t.Fatal("replacement lookup did not finish")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.entries["key"] != replacement || cache.hits != 1 || cache.builds != 2 || cache.bytes != int64(len("new-image")) {
		t.Fatalf("replacement accounting: entrySame=%v hits=%d builds=%d bytes=%d", cache.entries["key"] == replacement, cache.hits, cache.builds, cache.bytes)
	}
}

// The configured limits may hold more services than the worker-pool size, so a container that
// serves many functions does not recompile each one on every cold start.
func TestCompiledCacheConfiguredLimitsRaiseCapacity(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.js")
	if err := os.WriteFile(source, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, ok := snapshotCompiledSources([]string{source})
	if !ok {
		t.Fatal("fingerprint failed")
	}
	image := func(name string) string {
		path := filepath.Join(root, name)
		os.WriteFile(path, []byte("image-"+name), 0500)
		return path
	}
	// Each cache keeps its index under its own state directory.
	// Built-in behaviour: capacity follows the pool size (1 here).
	var small compiledCache
	smallState := t.TempDir()
	small.add("a", image("a1"), smallState, sources, 1)
	small.add("b", image("b1"), smallState, sources, 1)
	if len(small.entries) != 1 {
		t.Fatalf("built-in capacity: %d entries", len(small.entries))
	}
	// Configured limits: the entry limit wins over the pool size, the byte limit still applies.
	large := compiledCache{maxEntries: 3, maxBytes: 1 << 20}
	largeState := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d"} {
		large.add(name, image(name+"2"), largeState, sources, 1)
	}
	if len(large.entries) != 3 {
		t.Fatalf("configured capacity: %d entries", len(large.entries))
	}
	if large.limitBytes() != 1<<20 || small.limitBytes() != compiledCacheMaxBytes {
		t.Fatalf("limitBytes: %d %d", large.limitBytes(), small.limitBytes())
	}
	tiny := compiledCache{maxEntries: 8, maxBytes: 2 * int64(len("image-a3"))}
	tinyState := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		tiny.add(name, image(name+"3"), tinyState, sources, 1)
	}
	if len(tiny.entries) != 2 {
		t.Fatalf("byte limit: %d entries", len(tiny.entries))
	}
}
