package runtime

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/zhangjunzhao/go-edge-runtime/internal/s3fs"
)

func (m *Manager) s3Handler(out http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	w := m.workers[r.Header.Get("X-Go-Edge-Worker")]
	m.mu.Unlock()
	if w == nil || subtle.ConstantTimeCompare([]byte(r.Header.Get(authHeader)), []byte(w.Token)) != 1 {
		http.Error(out, "Unauthorized", 401)
		return
	}
	if r.Method != "POST" {
		http.Error(out, "Method not allowed", 405)
		return
	}
	if w.s3 == nil {
		http.Error(out, "S3 filesystem is not configured", 400)
		return
	}
	w.hostTasks.Add(1)
	defer w.hostTasks.Add(-1)
	var input s3fs.Request
	if err := json.NewDecoder(http.MaxBytesReader(out, r.Body, 16<<20)).Decode(&input); err != nil {
		apiError(out, 400, "TypeError", err)
		return
	}
	result, err := w.s3.Call(r.Context(), input)
	if err != nil {
		var fsError *s3fs.Error
		if !errors.As(err, &fsError) {
			fsError = &s3fs.Error{Name: "Error", Message: err.Error()}
		}
		jsonResponse(out, 400, fsError)
		return
	}
	if input.Op == "readFile" && r.Header.Get("Accept") == "application/octet-stream" {
		data, ok := result.([]byte)
		if !ok {
			apiError(out, 500, "Error", errors.New("S3 readFile returned a non-binary result"))
			return
		}
		out.Header().Set("Content-Type", "application/octet-stream")
		out.Header().Set("Content-Length", strconv.Itoa(len(data)))
		out.WriteHeader(http.StatusOK)
		_, _ = out.Write(data)
		return
	}
	jsonResponse(out, 200, result)
}
