package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/engine"
)

// A body above the inline limit streams over the JS framed socket rather than
// the native op. With Nagle left on, the tail chunk or REQUEST_END frame waits
// for the host's delayed ACK, adding ~40 ms to most such requests.
func TestFramedJSSocketDisablesNagleBeforeWriting(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required for the framed transport socket test")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer upstream.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	m := &Manager{
		Config:        Config{Policy: "per_worker"},
		workers:       map[string]*Worker{},
		controlToken:  "test-token",
		transport:     transport,
		mainTransport: transport,
	}
	m.workers["worker"] = &Worker{ID: "worker", Kind: "user", Address: upstream.URL, Token: "worker-token", done: make(chan struct{})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go m.serveFramedConnection(conn)
		}
	}()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "framed-transport.js"), engine.FramedTransport, 0600); err != nil {
		t.Fatal(err)
	}
	script := `import { createFramedTransport } from "./framed-transport.js";
const events = [];
const native = {
  async connect(options) {
    const conn = await Deno.connect(options);
    return {
      setNoDelay(value) { events.push("nodelay:" + value); conn.setNoDelay(value); },
      write(bytes) { events.push("write"); return conn.write(bytes); },
      read(bytes) { return conn.read(bytes); },
      close() { conn.close(); },
    };
  },
};
const transport = createFramedTransport(Deno.args[0], native, "test-token", 1);
const payload = new Uint8Array(1 << 20).map((_, i) => i % 251);
const lengths = [];
for (let i = 0; i < 3; i++) {
  const response = await transport.request({
    worker: "worker",
    method: "POST",
    url: "http://public.test/echo",
    headers: new Headers({ "content-length": String(payload.length) }),
    body: new Blob([payload]).stream(),
  });
  const body = new Uint8Array(await response.arrayBuffer());
  lengths.push(response.status === 200 && body.every((value, index) => value === payload[index]) ? body.length : -1);
}
console.log(JSON.stringify({ events: events.filter((event, index) => event !== "write" || events[index - 1] !== "write"), lengths }));
`
	if err := os.WriteFile(filepath.Join(root, "main.js"), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, deno, "run", "--quiet", "--no-lock", "--no-config", "--allow-net", "main.js", "tcp://"+listener.Addr().String())
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("framed transport script: %v: %s", err, stderr.String())
	}
	var result struct {
		Events  []string `json:"events"`
		Lengths []int    `json:"lengths"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("decode result %q: %v", stdout.String(), err)
	}
	// One pooled slot: a single connect, NODELAY before the handshake write,
	// and every streamed request reusing that socket.
	if len(result.Events) != 2 || result.Events[0] != "nodelay:true" || result.Events[1] != "write" {
		t.Fatalf("socket events = %v, want [nodelay:true write]", result.Events)
	}
	for i, length := range result.Lengths {
		if length != 1<<20 {
			t.Fatalf("request %d echoed %d bytes", i, length)
		}
	}
}
