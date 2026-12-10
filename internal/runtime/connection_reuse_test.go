package runtime

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// A client's "Connection: close" ends the public connection only. The worker
// still observes the header, but the pooled worker connection stays open.
func TestClientConnectionCloseKeepsPooledWorkerConnection(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve((req, info) => Response.json({connection: req.headers.get("connection"), carrier: req.headers.get("x-go-edge-connection"), port: info.remoteAddr.port}));`, 1)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	type seen struct {
		Connection *string `json:"connection"`
		Carrier    *string `json:"carrier"`
		Port       int     `json:"port"`
	}
	invoke := func(header, value string, close bool) seen {
		t.Helper()
		req := httptest.NewRequest("GET", m.controlURL+"/workers/"+w.ID, nil)
		req.Header.Set(authHeader, m.controlToken)
		req.Header.Set(urlHeader, "http://pool.test/")
		req.Header.Set(header, value)
		req.Close = close
		response := httptest.NewRecorder()
		m.controlHandler(response, req)
		var got seen
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || response.Code != 200 {
			t.Fatalf("worker response: %d %s", response.Code, response.Body.String())
		}
		return got
	}
	first := invoke("Connection", "close", true)
	second := invoke("Connection", "close", true)
	for _, got := range []seen{first, second} {
		if got.Connection == nil || *got.Connection != "close" || got.Carrier != nil {
			t.Fatalf("worker headers: connection=%v carrier=%v", got.Connection, got.Carrier)
		}
	}
	if first.Port != second.Port {
		t.Fatalf("worker connection was not reused: ports %d then %d", first.Port, second.Port)
	}
	// The carrier header is private to the host; a caller cannot inject it.
	forged := invoke(connectionHeader, "forged", false)
	if forged.Connection != nil || forged.Carrier != nil {
		t.Fatalf("forged carrier reached the worker: connection=%v carrier=%v", forged.Connection, forged.Carrier)
	}
}
