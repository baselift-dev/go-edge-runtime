package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func waitStandby(t *testing.T, m *Manager, o WorkerOptions, previous *Worker) *Worker {
	t.Helper()
	key, _ := standbyKey(o)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		found := m.standbys[key]
		m.mu.Unlock()
		if found != nil && found != previous {
			return found
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("standby was not started")
	return nil
}

func stopTestWorker(t *testing.T, m *Manager, w *Worker) {
	t.Helper()
	m.stopWorker(w, "TerminationRequested")
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop")
	}
}

func TestStandbyAdoptsOnlyUnchangedIdenticalOptions(t *testing.T) {
	m, root := fixtureManager(t, `const loaded = Date.now();
Deno.serve(async () => Response.json({ loaded, uptime: performance.now(), value: (await import("./value.json", { with: { type: "json" } })).default.value }));`, 4)
	m.Config.PrewarmWorkers = 2
	path := filepath.Join(root, "value.json")
	if err := os.WriteFile(path, []byte(`{"value":"one"}`), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	options := WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"A", "1"}}}
	// The first create only records the options; the second one prewarms.
	stopTestWorker(t, m, createTestWorker(t, m, options))
	m.mu.Lock()
	unused := len(m.standbys) + len(m.prewarming)
	m.mu.Unlock()
	if unused != 0 {
		t.Fatal("a single create started a standby")
	}
	first := createTestWorker(t, m, options)
	standby := waitStandby(t, m, options, nil)
	stopTestWorker(t, m, first)

	// Standby startup must not have evaluated the application module.
	time.Sleep(50 * time.Millisecond)
	adoptedAt := time.Now().UnixMilli()
	second := createTestWorker(t, m, options)
	if second != standby || m.prewarmHits.Load() != 1 {
		t.Fatalf("identical options did not adopt the standby: hits=%d", m.prewarmHits.Load())
	}
	var body struct {
		Loaded int64   `json:"loaded"`
		Uptime float64 `json:"uptime"`
		Value  string  `json:"value"`
	}
	if err := json.Unmarshal(invokeTest(t, m, second).Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Value != "one" || body.Loaded < adoptedAt {
		t.Fatalf("adopted worker = %+v, adopted at %d", body, adoptedAt)
	}
	// Documented difference (docs/WORKER_PREWARM.md): the time origin is the
	// process start, so it includes the wait before adoption.
	if body.Uptime < 50 {
		t.Fatalf("performance.now() = %v, want the standby wait included", body.Uptime)
	}

	// Different options never share a standby. The service pool reuses a live
	// worker regardless of options, so start from an empty pool.
	replacement := waitStandby(t, m, options, standby)
	stopTestWorker(t, m, second)
	other := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"A", "2"}}})
	if other == replacement || m.prewarmHits.Load() != 1 {
		t.Fatal("different options adopted a standby")
	}
	stopTestWorker(t, m, other)

	// A source edit invalidates the cached executable and its standby, as a
	// cache hit would, even with an unchanged size and modification time.
	if waitStandby(t, m, options, standby) != replacement {
		t.Fatal("another key's standby displaced this one")
	}
	if err := os.WriteFile(path, []byte(`{"value":"two"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	third := createTestWorker(t, m, options)
	if third == replacement || m.prewarmHits.Load() != 1 {
		t.Fatal("edited sources adopted a stale standby")
	}
	if err := json.Unmarshal(invokeTest(t, m, third).Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Value != "two" {
		t.Fatalf("edited source served %q", body.Value)
	}
	select {
	case <-replacement.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stale standby was not discarded")
	}
	if _, err := os.Stat(replacement.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale standby directory remains: %v", err)
	}
	if retired := m.retired.Load(); retired != 4 {
		t.Fatalf("standbys were counted as retired workers: %d", retired)
	}
}

func TestStandbyStoppedOnClose(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(() => new Response("ok"));`, 2)
	m.Config.PrewarmWorkers = 1
	options := WorkerOptions{ServicePath: root}
	stopTestWorker(t, m, createTestWorker(t, m, options))
	createTestWorker(t, m, options)
	standby := waitStandby(t, m, options, nil)
	pid := standby.cmd.Process.Pid
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m.Close(ctx)
	select {
	case <-standby.done:
	default:
		t.Fatal("Close returned before the standby exited")
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("standby process survived Close: %v", err)
	}
}

func TestPrewarmDoesNotReplaceRecentStandby(t *testing.T) {
	options := WorkerOptions{ServicePath: "/srv/fn"}
	key, _ := standbyKey(options)
	held := &Worker{standbyKey: "other", standbyAt: time.Now()}
	m := &Manager{
		Config:      Config{PrewarmWorkers: 1},
		standbys:    map[string]*Worker{"other": held},
		standbySeen: map[string]time.Time{key: time.Now()},
	}
	m.prewarm(options)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.prewarming) != 0 || m.standbys["other"] != held {
		t.Fatalf("a recreated key displaced a fresh standby: prewarming=%v", m.prewarming)
	}
}
