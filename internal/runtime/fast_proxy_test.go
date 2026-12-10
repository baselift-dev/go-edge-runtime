package runtime

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newMainProxyTestManager(t *testing.T, upstream string) (*Manager, *Worker) {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	m := &Manager{
		Config:        Config{Policy: "per_worker"},
		transport:     transport,
		mainTransport: transport,
		workers:       map[string]*Worker{},
	}
	w := &Worker{Kind: "main", Address: upstream, Token: "test-token", done: make(chan struct{})}
	t.Cleanup(func() { transport.CloseIdleConnections() })
	return m, w
}

func TestMainFastProxyCopiesFiniteResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(authHeader); got != "test-token" {
			t.Errorf("worker token = %q", got)
		}
		if got := r.URL.RequestURI(); got != "/hello?x=1" {
			t.Errorf("worker URI = %q", got)
		}
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "finite")
	}))
	defer upstream.Close()
	m, worker := newMainProxyTestManager(t, upstream.URL)
	request := httptest.NewRequest(http.MethodGet, "http://public.test/hello?x=1", nil)
	response := httptest.NewRecorder()
	m.proxy(response, request, worker, "")
	if response.Code != http.StatusCreated || response.Header().Get("X-Upstream") != "yes" || response.Body.String() != "finite" {
		t.Fatalf("response = status %d headers %v body %q", response.Code, response.Header(), response.Body.String())
	}
}

func TestMainFastProxyFlushesStreamingResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("upstream writer does not flush")
		}
		_, _ = io.WriteString(w, "first")
		flusher.Flush()
		time.Sleep(120 * time.Millisecond)
		_, _ = io.WriteString(w, "last")
		flusher.Flush()
	}))
	defer upstream.Close()
	m, worker := newMainProxyTestManager(t, upstream.URL)
	public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.proxy(w, r, worker, "") }))
	defer public.Close()
	started := time.Now()
	response, err := http.Get(public.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	first := make([]byte, 5)
	if _, err = io.ReadFull(response.Body, first); err != nil {
		t.Fatal(err)
	}
	if string(first) != "first" {
		t.Fatalf("first chunk = %q", first)
	}
	if elapsed := time.Since(started); elapsed > 90*time.Millisecond {
		t.Fatalf("first chunk buffered for %s", elapsed)
	}
	rest, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rest)) != "last" {
		t.Fatalf("remaining body = %q", rest)
	}
}
