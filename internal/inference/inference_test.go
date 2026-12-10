package inference

import (
	"context"
	"encoding/binary"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func requireLibrary(t *testing.T) {
	t.Helper()
	path := os.Getenv("TEST_ONNX_LIB")
	if path == "" {
		t.Skip("TEST_ONNX_LIB is required for real ONNX execution")
	}
	t.Setenv("ONNXRUNTIME_LIB", path)
}
func model(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("../../integration/functions/onnx/models", name+".onnx"))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func floats(v ...float32) []byte {
	b := make([]byte, len(v)*4)
	for i, n := range v {
		binary.LittleEndian.PutUint32(b[i*4:], math.Float32bits(n))
	}
	return b
}

type fakeNativeSession struct {
	closed atomic.Int32
}

func (s *fakeNativeSession) names() ([]string, []string) { return nil, nil }
func (s *fakeNativeSession) run(context.Context, map[string]Tensor) (map[string]Tensor, error) {
	return nil, nil
}
func (s *fakeNativeSession) close() { s.closed.Add(1) }

func TestReleaseOwnerRetiresUnownedSessions(t *testing.T) {
	first := &fakeNativeSession{}
	shared := &fakeNativeSession{}
	s := &Store{sessions: map[string]*entry{
		"first":  {native: first, owners: map[string]bool{"worker-a": true}},
		"shared": {native: shared, owners: map[string]bool{"worker-a": true, "worker-b": true}},
	}}

	s.ReleaseOwner("worker-a")
	if got := first.closed.Load(); got != 0 {
		t.Fatalf("first session closed during owner release: %d", got)
	}
	if got := shared.closed.Load(); got != 0 {
		t.Fatalf("shared session close count=%d want=0", got)
	}
	if _, ok := s.sessions["first"]; !ok {
		t.Fatal("unowned session was eagerly removed during owner release")
	}
	if _, ok := s.sessions["shared"]; !ok {
		t.Fatal("session owned by another worker was removed")
	}
	if removed := s.Cleanup(); removed != 1 {
		t.Fatalf("cleanup after first owner release removed=%d want=1", removed)
	}
	if got := first.closed.Load(); got != 1 {
		t.Fatalf("first session close count=%d want=1", got)
	}

	s.ReleaseOwner("worker-b")
	if got := shared.closed.Load(); got != 0 {
		t.Fatalf("shared session closed during second owner release: %d", got)
	}
	if removed := s.Cleanup(); removed != 1 {
		t.Fatalf("cleanup after second owner release removed=%d want=1", removed)
	}
	if got := shared.closed.Load(); got != 1 {
		t.Fatalf("shared session close count=%d want=1", got)
	}
}
func TestRealSessionConcurrentInferenceAndLifecycle(t *testing.T) {
	requireLibrary(t)
	s := new(Store)
	defer s.Close()
	ctx := context.Background()
	source := model(t, "float32")
	info, e := s.Load(ctx, source)
	if e != nil {
		t.Fatal(e)
	}
	again, e := s.Load(ctx, source)
	if e != nil || again.ID != info.ID {
		t.Fatalf("cache: %v %+v", e, again)
	}
	if strings.Join(info.Inputs, ",") != "x,y" || strings.Join(info.Outputs, ",") != "output" {
		t.Fatalf("metadata: %+v", info)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.Run(ctx, info.ID, map[string]Tensor{"x": {Type: "float32", Dims: []int64{3}, Data: floats(1, 2, 3)}, "y": {Type: "float32", Dims: []int64{3}, Data: floats(4, 5, 6)}})
			if err != nil {
				t.Error(err)
				return
			}
			if string(out["output"].Data) != string(floats(5, 7, 9)) {
				t.Errorf("wrong output: %+v", out)
			}
		}()
	}
	wg.Wait()
	_, e = s.Run(ctx, info.ID, map[string]Tensor{"x": {Type: "float32", Dims: []int64{3}, Data: floats(1)}})
	if e == nil || !strings.Contains(e.Error(), "invalid tensor length") {
		t.Fatalf("shape validation: %v", e)
	}
	s.Close()
	if _, e = s.Run(ctx, info.ID, nil); e == nil {
		t.Fatal("run succeeded after close")
	}
}

func TestCancelledLoadDoesNotRetainSession(t *testing.T) {
	requireLibrary(t)
	s := new(Store)
	defer s.Close()
	data := model(t, "float32")
	if _, err := s.Load(WithOwner(context.Background(), "alive"), data); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(WithOwner(context.Background(), "exited"))
	cancel()
	if _, err := s.Load(ctx, data); err != context.Canceled {
		t.Fatalf("cancelled worker reacquired a cached session: %v", err)
	}
	s.ReleaseOwner("alive")
	if removed := s.Cleanup(); removed != 1 {
		t.Fatalf("released owner cleanup removed %d sessions, want 1", removed)
	}
}
func TestRealStringTensorAndInvalidModel(t *testing.T) {
	requireLibrary(t)
	s := new(Store)
	defer s.Close()
	ctx := context.Background()
	info, e := s.Load(ctx, model(t, "string-cast"))
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.Run(ctx, info.ID, map[string]Tensor{"x": {Type: "string", Dims: []int64{2}, Strings: []string{"2.5", "-3"}}})
	if e != nil {
		t.Fatal(e)
	}
	if string(out["output"].Data) != string(floats(2.5, -3)) {
		t.Fatalf("wrong cast: %+v", out)
	}
	if _, e = s.Load(ctx, []byte("not a model")); e == nil {
		t.Fatal("invalid model accepted")
	}
}

func TestGTETokenizerAndRealEmbedding(t *testing.T) {
	requireLibrary(t)
	tokenizerPath := os.Getenv("TEST_GTE_TOKENIZER")
	modelPath := os.Getenv("TEST_GTE_MODEL")
	if tokenizerPath == "" || modelPath == "" {
		t.Skip("TEST_GTE_TOKENIZER and TEST_GTE_MODEL enable the full local model test")
	}
	raw, e := os.ReadFile(tokenizerPath)
	if e != nil {
		t.Fatal(e)
	}
	tokenizer, e := parseTokenizer(raw)
	if e != nil {
		t.Fatal(e)
	}
	ids, mask := tokenizer.encode("Hello world!")
	expected := []int64{101, 7592, 2088, 999, 102}
	for i, id := range expected {
		if ids[i] != id || mask[i] != 1 {
			t.Fatalf("token %d: %d %d", i, ids[i], mask[i])
		}
	}
	if len(ids) != 128 || mask[127] != 0 {
		t.Fatal("padding mismatch")
	}
	raw, e = os.ReadFile(modelPath)
	if e != nil {
		t.Fatal(e)
	}
	s := new(Store)
	defer s.Close()
	info, e := s.Load(context.Background(), raw)
	if e != nil {
		t.Fatal(e)
	}
	s.gteTokenizer = tokenizer
	s.gteID = info.ID
	result, e := s.Embed(context.Background(), "Hello world!", true, true)
	if e != nil {
		t.Fatal(e)
	}
	if len(result) != 384 {
		t.Fatalf("embedding dimensions: %d", len(result))
	}
	var norm float64
	for _, v := range result {
		norm += float64(v) * float64(v)
	}
	if math.Abs(norm-1) > 1e-5 {
		t.Fatalf("normalization: %g", norm)
	}
}

func TestURLModelCacheAndWorkerOwnership(t *testing.T) {
	requireLibrary(t)
	cache := t.TempDir()
	t.Setenv("EXT_AI_CACHE_DIR", cache)
	source := model(t, "float32")
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.Write(source) }))
	defer server.Close()
	address := server.URL + "/model.onnx"
	a, b := WithOwner(context.Background(), "a"), WithOwner(context.Background(), "b")
	s := new(Store)
	info, e := s.Load(a, []byte(address))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Load(b, []byte(address)); e != nil {
		t.Fatal(e)
	}
	if n := s.Cleanup(); n != 0 {
		t.Fatalf("removed active session: %d", n)
	}
	s.ReleaseOwner("a")
	if n := s.Cleanup(); n != 0 {
		t.Fatal("removed second worker's session")
	}
	s.ReleaseOwner("b")
	if n := s.Cleanup(); n != 1 {
		t.Fatalf("released owners left %d sessions for cleanup, want 1", n)
	}
	s.Close()
	other := new(Store)
	defer other.Close()
	if _, e = other.Load(a, []byte(address)); e != nil {
		t.Fatal(e)
	}
	if requests.Load() != 1 {
		t.Fatalf("disk cache caused %d downloads", requests.Load())
	}
	other.ReleaseOwner("a")
	other.Cleanup()
	if e = os.WriteFile(filepath.Join(cache, "model", info.ID, "model.onnx"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = other.Load(a, []byte(address)); e != nil {
		t.Fatal(e)
	}
	if requests.Load() != 2 {
		t.Fatal("corrupt model cache was not downloaded again")
	}
}

func TestNativeURLSessionID(t *testing.T) {
	if got := urlID("http://127.0.0.1:9000/_internal/onnx-model/float32"); got != "768511216365987692" {
		t.Fatalf("native URL session ID: %s", got)
	}
}
