package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A user-worker request crosses the main worker's HTTP listener and the framed
// listener; both are Unix sockets in directories only the host's UID can enter.
// The main worker reaches the framed socket through the engine's native
// connectUnix op.
func TestMainWorkerUsesPrivateUnixSockets(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required for real engine integration tests")
	}
	m := startFramedMain(t, deno, `Deno.serve(req => new Response("user " + new URL(req.url).pathname));`, `let listened;
Deno.serve({ onListen(address) { listened = address; } }, async (req, info) => {
  if (new URL(req.url).pathname.startsWith("/user/")) {
    const worker = await EdgeRuntime.userWorkers.create({ servicePath: USER, memoryLimitMb: 150, workerTimeoutMs: 60000, noModuleCache: false, envVars: [] });
    return await worker.fetch(req);
  }
  return Response.json({ url: req.url, listened, remote: info.remoteAddr, keys: Object.keys(info) });
});`)

	framePath, ok := strings.CutPrefix(m.frameURL, "unix://")
	if !ok {
		t.Fatalf("frame URL = %q, want a Unix socket", m.frameURL)
	}
	for _, path := range []string{framePath, m.main.listenPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			t.Fatalf("%s: %v, mode %v", path, err, info)
		}
		dir, err := os.Stat(filepath.Dir(path))
		if err != nil || dir.Mode().Perm() != 0700 {
			t.Fatalf("%s: directory mode %v, %v", path, dir.Mode().Perm(), err)
		}
	}
	if !strings.HasSuffix(m.main.Address, ".sock") {
		t.Fatalf("main address = %q", m.main.Address)
	}

	get := func(target string) *httptest.ResponseRecorder {
		return serveRecorded(m, httptest.NewRequest(http.MethodGet, target, nil))
	}
	// Native's main worker reports a fixed public address, never the socket.
	response := get("http://public.example/info?x=1")
	var info struct {
		URL      string         `json:"url"`
		Listened map[string]any `json:"listened"`
		Remote   map[string]any `json:"remote"`
		Keys     []string       `json:"keys"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &info); err != nil {
		t.Fatalf("main response %d %q: %v", response.Code, response.Body, err)
	}
	if info.URL != "http://public.example/info?x=1" ||
		fmt.Sprint(info.Listened) != "map[hostname:0.0.0.0 port:9999]" ||
		fmt.Sprint(info.Remote) != "map[hostname:0.0.0.0 port:9999 transport:tcp]" ||
		fmt.Sprint(info.Keys) != "[remoteAddr]" {
		t.Fatalf("main request info = %+v", info)
	}

	if response := get("http://public.example/user/path"); response.Code != http.StatusOK || response.Body.String() != "user /user/path" {
		t.Fatalf("user response = %d %q", response.Code, response.Body)
	}
	if m.framedRequests.Load() == 0 {
		t.Fatal("the user request did not use the framed listener")
	}
}

// startFramedMain starts a manager with the framed transport whose main
// service runs mainSource; USER in mainSource names a user service running
// userSource.
func startFramedMain(t *testing.T, deno, userSource, mainSource string) *Manager {
	t.Helper()
	t.Setenv("GO_EDGE_EXPERIMENTAL_FRAMED_TRANSPORT", "1")
	userRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(userRoot, "index.ts"), []byte(userSource), 0600); err != nil {
		t.Fatal(err)
	}
	mainRoot := t.TempDir()
	source := fmt.Sprintf("const USER = %q;\n%s", userRoot, mainSource)
	if err := os.WriteFile(filepath.Join(mainRoot, "index.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	// t.TempDir paths carry the test name and can exceed sun_path.
	stateDir, err := os.MkdirTemp("", "ge")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(stateDir) })
	m, err := NewManager(Config{Deno: deno, StateDir: stateDir, MainService: mainRoot, Policy: "per_worker", MaxParallelism: 2, RequestWait: 5 * time.Second, GracefulExit: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		m.Close(ctx)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return m
}

func serveRecorded(m *Manager, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	m.ServeHTTP(response, request)
	return response
}
