package runtime

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func controlCreate(t *testing.T, m *Manager, payload string) (string, bool) {
	t.Helper()
	req := httptest.NewRequest("POST", m.controlURL+"/workers", strings.NewReader(payload))
	req.Header.Set(authHeader, m.controlToken)
	response := httptest.NewRecorder()
	m.controlHandler(response, req)
	var created struct {
		Key    string
		Reused bool
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || response.Code != 200 || created.Key == "" {
		t.Fatalf("create %s = %d %q", payload, response.Code, response.Body)
	}
	if want := `{"key":"` + created.Key + `","reused":` + strconv.FormatBool(created.Reused) + "}\n"; response.Body.String() != want {
		t.Fatalf("create body = %q, want %q", response.Body, want)
	}
	return created.Key, created.Reused
}

// A repeated create payload skips decoding only when a pooled worker can be
// reused; reservations, retirement and forceCreate still take the full path.
func TestRepeatedCreatePayloadReusesOnlyAvailableWorkers(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 2)
	payload := `{"servicePath":` + string(mustJSON(t, root)) + `,"envVars":[],"noModuleCache":false,"forceCreate":false,"allowRemoteModules":true}`
	first, reused := controlCreate(t, m, payload)
	if reused {
		t.Fatal("the first create reused a worker")
	}
	if key, reused := controlCreate(t, m, payload); key != first || !reused {
		t.Fatalf("repeated create = %s %v, want %s reused", key, reused, first)
	}
	if service, ok := m.createReuse.service([]byte(payload)); !ok || service != root {
		t.Fatalf("payload cache = %q %v", service, ok)
	}

	forced := strings.Replace(payload, `"forceCreate":false`, `"forceCreate":true`, 1)
	one, _ := controlCreate(t, m, forced)
	two, _ := controlCreate(t, m, forced)
	if one == first || two == first || one == two {
		t.Fatalf("forceCreate reused a worker: %s %s %s", first, one, two)
	}
	if _, ok := m.createReuse.service([]byte(forced)); ok {
		t.Fatal("a forceCreate payload was cached")
	}

	m.mu.Lock()
	var workers []*Worker
	for _, w := range m.workers {
		if w.Kind == "user" {
			workers = append(workers, w)
		}
	}
	m.mu.Unlock()
	for _, w := range workers {
		m.stopWorker(w, "test")
	}
	if key, reused := controlCreate(t, m, payload); reused || key == first || key == one || key == two {
		t.Fatalf("create after retirement = %s %v", key, reused)
	}
}

func TestRepeatedCreatePayloadRespectsRequestReservations(t *testing.T) {
	m, root := fixtureManager(t, poolCounterSource, 2)
	m.Config.Policy = "per_request"
	payload := `{"servicePath":` + string(mustJSON(t, root)) + `,"envVars":[],"noModuleCache":false,"forceCreate":false,"allowRemoteModules":true}`
	first, _ := controlCreate(t, m, payload)
	second, reused := controlCreate(t, m, payload)
	if second == first || reused {
		t.Fatalf("a reserved worker was handed out again: %s %s %v", first, second, reused)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
