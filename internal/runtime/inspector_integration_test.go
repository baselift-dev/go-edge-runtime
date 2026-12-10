package runtime

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func inspectorFixtureFor(t *testing.T, mode string, main, commonJS bool) (*Manager, string) {
	t.Helper()
	cache, deno := os.Getenv("TEST_DENO_INSPECTOR_CACHE"), os.Getenv("TEST_DENO_BIN")
	if cache == "" || deno == "" {
		t.Skip("TEST_DENO_INSPECTOR_CACHE and TEST_DENO_BIN are required for real inspector engines")
	}
	t.Setenv("DENO_COMPILE_CACHE", cache)
	manifestData, err := os.ReadFile(filepath.Join(cache, "dl", "release", "v2.1.4", "go-edge-engine.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ArchiveSHA256 string `json:"archive_sha256"`
		CLISHA256     string `json:"deno_cli_sha256"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	previousArchive, previousCLI := builtInspectorArchiveSHA256, builtInspectorCLISHA256
	builtInspectorArchiveSHA256, builtInspectorCLISHA256 = manifest.ArchiveSHA256, manifest.CLISHA256
	t.Cleanup(func() {
		builtInspectorArchiveSHA256, builtInspectorCLISHA256 = previousArchive, previousCLI
	})
	root := t.TempDir()
	sources := map[string]string{"index.ts": `import {value} from "./dependency.ts";Deno.serve(()=>new Response(value));`, "dependency.ts": `export const value = "inspector-ready";`}
	if commonJS {
		sources = map[string]string{
			"package.json":   `{"type":"commonjs","main":"index.cjs"}`,
			"index.cjs":      `const {value}=require("./dependency.cjs");Deno.serve(()=>new Response(value));`,
			"dependency.cjs": `exports.value="commonjs-inspector-ready";`,
		}
	}
	for name, source := range sources {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := Config{Deno: deno, StateDir: t.TempDir(), Policy: "per_worker", MaxParallelism: 2, RequestWait: 10 * time.Second, GracefulExit: 500 * time.Millisecond, Inspect: "127.0.0.1:0", InspectMode: mode, InspectMain: main}
	if main {
		c.MainService = root
		c.EventWorker = t.TempDir()
		if err := os.WriteFile(filepath.Join(c.EventWorker, "index.ts"), []byte(`for await(const event of new EventManager()) {}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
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

func inspectorFixture(t *testing.T, mode string, main bool) (*Manager, string) {
	t.Helper()
	return inspectorFixtureFor(t, mode, main, false)
}

func commonJSInspectorFixture(t *testing.T, mode string) (*Manager, string) {
	t.Helper()
	return inspectorFixtureFor(t, mode, false, true)
}

type inspectorTestClient struct {
	t          *testing.T
	connection *websocket.Conn
	next       int
	scripts    map[string]string
	events     []map[string]any
}

func connectInspector(t *testing.T, m *Manager, w *Worker) *inspectorTestClient {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := m.inspector.metadata(context.Background(), w.inspector); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inspector target did not register")
		}
		time.Sleep(20 * time.Millisecond)
	}
	connection, _, err := websocket.DefaultDialer.Dial("ws://"+m.inspector.server.Addr+"/ws/"+w.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	return &inspectorTestClient{t: t, connection: connection, next: 40, scripts: map[string]string{}}
}

func (c *inspectorTestClient) read() map[string]any {
	c.t.Helper()
	c.connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	var message map[string]any
	if err := c.connection.ReadJSON(&message); err != nil {
		c.t.Fatal(err)
	}
	if method, ok := message["method"].(string); ok {
		c.events = append(c.events, message)
		if method == "Debugger.scriptParsed" {
			params := message["params"].(map[string]any)
			c.scripts[params["scriptId"].(string)] = params["url"].(string)
		}
	}
	return message
}

func (c *inspectorTestClient) call(method string, params any) map[string]any {
	c.t.Helper()
	c.next += 7 // Different from the relay's IDs, including its injected commands.
	id := c.next
	if params == nil {
		params = map[string]any{}
	}
	if err := c.connection.WriteJSON(map[string]any{"id": id, "method": method, "params": params}); err != nil {
		c.t.Fatal(err)
	}
	for {
		message := c.read()
		if message["id"] != float64(id) {
			continue
		}
		if message["error"] != nil {
			c.t.Fatalf("%s: %+v", method, message)
		}
		return message["result"].(map[string]any)
	}
}

func (c *inspectorTestClient) paused() map[string]any {
	c.t.Helper()
	for {
		for _, event := range c.events {
			if event["method"] == "Debugger.paused" {
				return event["params"].(map[string]any)
			}
		}
		c.read()
	}
}

func TestInspectorCreateReturnsBeforeConnectionAndFetchWaits(t *testing.T) {
	for _, mode := range []string{"inspect-wait", "inspect-brk"} {
		t.Run(mode, func(t *testing.T) {
			m, root := inspectorFixture(t, mode, false)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			zero := uint64(0)
			w, err := m.Create(ctx, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &zero, CPUTimeHardLimitMs: &zero})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-w.addressReady:
				t.Fatal("user handler started before debugger connection")
			default:
			}
			response := make(chan *httptest.ResponseRecorder, 1)
			go func() { response <- pooledInvoke(t, m, w) }()
			select {
			case result := <-response:
				t.Fatalf("fetch completed before debugger: %d %s", result.Code, result.Body.String())
			case <-time.After(50 * time.Millisecond):
			}
			client := connectInspector(t, m, w)
			client.call("Runtime.enable", nil)
			client.call("Debugger.enable", nil)
			client.call("Runtime.runIfWaitingForDebugger", nil)
			if mode == "inspect-brk" {
				paused := client.paused()
				location := paused["callFrames"].([]any)[0].(map[string]any)["location"].(map[string]any)
				if !strings.HasSuffix(client.scripts[location["scriptId"].(string)], "/dependency.ts") || paused["reason"] != "debugCommand" {
					t.Fatalf("initial user dependency pause: %+v", paused)
				}
				value := client.call("Runtime.evaluate", map[string]any{"expression": "typeof EdgeRuntime.waitUntil", "returnByValue": true})
				if value["result"].(map[string]any)["value"] != "function" {
					t.Fatalf("bootstrap incomplete at user pause: %+v", value)
				}
				select {
				case <-response:
					t.Fatal("fetch completed while user module paused")
				default:
				}
				client.call("Debugger.resume", nil)
			}
			select {
			case result := <-response:
				if result.Code != 200 || result.Body.String() != "inspector-ready" {
					t.Fatalf("fetch after resume: %d %s", result.Code, result.Body.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fetch did not resume")
			}
			client.connection.Close()
		})
	}
}

func TestCommonJSInspectorV5AllModes(t *testing.T) {
	for _, mode := range []string{"inspect", "inspect-wait", "inspect-brk"} {
		m, root := commonJSInspectorFixture(t, mode)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		zero := uint64(0)
		w, err := m.Create(ctx, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &zero, CPUTimeHardLimitMs: &zero})
		if err != nil {
			cancel()
			t.Fatalf("%s create: %v", mode, err)
		}
		client := connectInspector(t, m, w)
		client.call("Runtime.enable", nil)
		client.call("Debugger.enable", nil)

		response := make(chan *httptest.ResponseRecorder, 1)
		go func() { response <- pooledInvoke(t, m, w) }()
		if mode != "inspect" {
			select {
			case result := <-response:
				cancel()
				t.Fatalf("%s CommonJS fetch completed before debugger: %d %s", mode, result.Code, result.Body.String())
			case <-time.After(50 * time.Millisecond):
			}
			client.call("Runtime.runIfWaitingForDebugger", nil)
		}
		if mode == "inspect-brk" {
			paused := client.paused()
			frame := paused["callFrames"].([]any)[0].(map[string]any)
			location := frame["location"].(map[string]any)
			url := client.scripts[location["scriptId"].(string)]
			if !strings.HasSuffix(url, ".cjs") || !strings.Contains(url, root) {
				cancel()
				t.Fatalf("%s initial CommonJS pause escaped user graph: %q %+v", mode, url, paused)
			}
			client.call("Debugger.resume", nil)
		}
		select {
		case result := <-response:
			if result.Code != 200 || result.Body.String() != "commonjs-inspector-ready" {
				cancel()
				t.Fatalf("%s CommonJS fetch after debugger: %d %s", mode, result.Code, result.Body.String())
			}
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("%s CommonJS fetch did not complete", mode)
		}
		client.connection.Close()
		stop, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
		m.Close(stop)
		stopCancel()
		cancel()
	}
}

func TestInspectorMainStartsWithoutWaitingAndExcludesEvents(t *testing.T) {
	m, _ := inspectorFixture(t, "inspect-brk", true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if m.main.inspector == nil || m.main.inspector.mode != "inspect" || m.event.inspector != nil {
		t.Fatal("main/event inspector mode mismatch")
	}
	client := connectInspector(t, m, m.main)
	if len(m.inspector.targets()) != 1 {
		t.Fatal("event worker exposed an inspector target")
	}
	client.call("Runtime.enable", nil)
	value := client.call("Runtime.evaluate", map[string]any{"expression": "1+2", "returnByValue": true})
	if value["result"].(map[string]any)["value"] != float64(3) {
		t.Fatalf("main evaluate: %+v", value)
	}
	client.connection.Close()
}

func TestInspectorCloseWhileWaitingOrPaused(t *testing.T) {
	for _, paused := range []bool{false, true} {
		name := "waiting"
		if paused {
			name = "paused"
		}
		t.Run(name, func(t *testing.T) {
			m, root := inspectorFixture(t, "inspect-brk", false)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			w, err := m.Create(ctx, WorkerOptions{ServicePath: root})
			if err != nil {
				t.Fatal(err)
			}
			var client *inspectorTestClient
			if paused {
				client = connectInspector(t, m, w)
				client.call("Runtime.enable", nil)
				client.call("Debugger.enable", nil)
				client.call("Runtime.runIfWaitingForDebugger", nil)
				client.paused()
			}
			closed := make(chan struct{})
			go func() {
				stop, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				m.Close(stop)
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown blocked on debugger")
			}
			select {
			case <-w.done:
			default:
				t.Fatal("worker survived shutdown")
			}
			if client != nil {
				client.connection.SetReadDeadline(time.Now().Add(time.Second))
				for {
					if _, _, err := client.connection.ReadMessage(); err != nil {
						break
					}
				}
			}
		})
	}
}

func TestCommonJSInspectorCloseWhileWaitingOrPaused(t *testing.T) {
	for _, paused := range []bool{false, true} {
		state := "waiting"
		if paused {
			state = "paused"
		}
		m, root := commonJSInspectorFixture(t, "inspect-brk")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		w, err := m.Create(ctx, WorkerOptions{ServicePath: root})
		if err != nil {
			cancel()
			t.Fatalf("CommonJS %s create: %v", state, err)
		}
		var client *inspectorTestClient
		if paused {
			client = connectInspector(t, m, w)
			client.call("Runtime.enable", nil)
			client.call("Debugger.enable", nil)
			client.call("Runtime.runIfWaitingForDebugger", nil)
			client.paused()
		}
		closed := make(chan struct{})
		go func() {
			stop, stopCancel := context.WithTimeout(context.Background(), time.Second)
			defer stopCancel()
			m.Close(stop)
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("CommonJS shutdown blocked while %s", state)
		}
		select {
		case <-w.done:
		default:
			cancel()
			t.Fatalf("CommonJS worker survived %s shutdown", state)
		}
		if client != nil {
			client.connection.SetReadDeadline(time.Now().Add(time.Second))
			for {
				if _, _, err := client.connection.ReadMessage(); err != nil {
					break
				}
			}
		}
		cancel()
	}
}

func TestInspectorHidesPrivateS3Thread(t *testing.T) {
	m, root := inspectorFixture(t, "inspect-brk", false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	w, err := m.Create(ctx, WorkerOptions{ServicePath: root, S3FSConfig: map[string]any{
		"endpointUrl": "http://127.0.0.1:1", "region": "us-east-1",
		"credentials": map[string]any{"accessKeyId": "test", "secretAccessKey": "test"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	client := connectInspector(t, m, w)
	client.call("Runtime.enable", nil)
	client.call("Debugger.enable", nil)
	client.call("Runtime.runIfWaitingForDebugger", nil)
	paused := client.paused()
	frame := paused["callFrames"].([]any)[0].(map[string]any)
	if !strings.HasSuffix(client.scripts[frame["location"].(map[string]any)["scriptId"].(string)], "/dependency.ts") {
		t.Fatalf("S3 setup changed initial application pause: %+v", paused)
	}
	client.call("Debugger.resume", nil)
	result := pooledInvoke(t, m, w)
	if result.Code != 200 || result.Body.String() != "inspector-ready" {
		t.Fatalf("handler after S3 setup: %d %s", result.Code, result.Body.String())
	}
	w.inspector.mu.Lock()
	address := w.inspector.address
	w.inspector.mu.Unlock()
	response, err := m.inspector.client.Get("http://" + address + "/json/list")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var private []map[string]any
	if err := json.NewDecoder(response.Body).Decode(&private); err != nil || len(private) < 2 {
		t.Fatalf("private helper was not exercised: %v %+v", err, private)
	}
	public := httptest.NewRecorder()
	m.inspector.ServeHTTP(public, httptest.NewRequest("GET", "/json/list", nil))
	var targets []map[string]any
	if err := json.Unmarshal(public.Body.Bytes(), &targets); err != nil || len(targets) != 1 || targets[0]["id"] != w.ID {
		t.Fatalf("private helper exposed: %v %s", err, public.Body.String())
	}
	client.connection.Close()
}
