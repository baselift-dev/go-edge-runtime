package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

// The main worker sees the public URL and no transport headers, also through
// clone() and new Request(request), which copy the served header list rather
// than request.headers. The engine rewrites the served request in place, so
// its headers stay immutable as in native, and builds relayed responses from
// header lists.
func TestServedRequestRewrite(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required for real engine integration tests")
	}
	m := startFramedMain(t, deno, `Deno.serve(req => new Response("made " + req.headers.get("x-client"), {
  status: 201,
  headers: [["x-one", "1"], ["x-two", "a"], ["x-two", "b"], ["set-cookie", "a=1"], ["set-cookie", "b=2"]],
}));`, `const fields = (headers) => [...headers].filter(([name]) => name === "x-client" || name.startsWith("x-go-edge"));
Deno.serve(async (req) => {
  if (new URL(req.url).pathname === "/ws") {
    // A derived request upgrades the served connection once tagged.
    const derived = new Request(req.url, { headers: req.headers });
    EdgeRuntime.applySupabaseTag(req, derived);
    const { socket, response } = Deno.upgradeWebSocket(derived);
    socket.onmessage = (event) => socket.send("echo " + event.data);
    return response;
  }
  if (new URL(req.url).pathname === "/user") {
    const worker = await EdgeRuntime.userWorkers.create({ servicePath: USER, memoryLimitMb: 150, workerTimeoutMs: 60000, noModuleCache: false, envVars: [] });
    return await worker.fetch(req);
  }
  const clone = req.clone(), copy = new Request(req);
  const seen = {
    url: [req.url, clone.url, copy.url],
    headers: [fields(req.headers), fields(clone.headers), fields(copy.headers)],
  };
  try { req.headers.set("x-probe", "1"); } catch { seen.immutable = true; }
  return Response.json(seen);
});`)

	request := httptest.NewRequest(http.MethodGet, "http://public.example/inspect?q=1", nil)
	request.Header.Set("X-Client", "yes")
	request.Header.Set("X-Go-Edge-Token", "forged")
	request.Header.Set("X-Go-Edge-URL", "http://forged.example/")
	response := serveRecorded(m, request)
	var seen struct {
		URL       []string
		Headers   [][][]string
		Immutable bool
	}
	if err := json.Unmarshal(response.Body.Bytes(), &seen); err != nil {
		t.Fatalf("main response %d %q: %v", response.Code, response.Body, err)
	}
	const url = "http://public.example/inspect?q=1"
	client := [][]string{{"x-client", "yes"}}
	if !reflect.DeepEqual(seen.URL, []string{url, url, url}) ||
		!reflect.DeepEqual(seen.Headers, [][][]string{client, client, client}) ||
		!seen.Immutable {
		t.Fatalf("main request = %+v", seen)
	}

	request = httptest.NewRequest(http.MethodGet, "http://public.example/user", nil)
	request.Header.Set("X-Client", "yes")
	response = serveRecorded(m, request)
	header := response.Result().Header
	if response.Code != http.StatusCreated || response.Body.String() != "made yes" ||
		header.Get("X-One") != "1" || strings.Join(header.Values("X-Two"), ", ") != "a, b" ||
		!reflect.DeepEqual(header.Values("Set-Cookie"), []string{"a=1", "b=2"}) {
		t.Fatalf("user response = %d %q %v", response.Code, response.Body, header)
	}
	if m.framedRequests.Load() == 0 {
		t.Fatal("the user request did not use the framed listener")
	}

	server := httptest.NewServer(m)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatalf("upgrade through a tagged request: %v", err)
	}
	defer conn.Close()
	if err = conn.WriteMessage(websocket.TextMessage, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, message, err := conn.ReadMessage(); err != nil || string(message) != "echo hi" {
		t.Fatalf("websocket echo = %q, %v", message, err)
	}
}
