package runtime

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFramedBodyForwardsBeforeUploadEnds(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 128<<10) // 2 MiB
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := make([]byte, 1)
		if _, err := io.ReadFull(r.Body, first); err != nil {
			t.Errorf("first body byte: %v", err)
			return
		}
		close(started)
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("request body: %v", err)
		}
		fmt.Fprintf(w, "%d %d", r.ContentLength, 1+len(rest))
	}))
	defer upstream.Close()
	worker, conn, reader := dialFramedTestWorker(t, upstream.URL)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	size := strconv.Itoa(len(payload))
	writeFramedTestMetadata(t, conn, worker.ID, "http://public.test/upload", [2]string{"Content-Length", size})
	writeFramedTestFrame(t, conn, frameRequestBody, payload[:256<<10])
	// The worker must see the body while the engine still holds the rest.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the body was not forwarded before the upload ended")
	}
	for offset := 256 << 10; offset < len(payload); offset += 256 << 10 {
		writeFramedTestFrame(t, conn, frameRequestBody, payload[offset:offset+256<<10])
	}
	writeFramedTestFrame(t, conn, frameRequestEnd, nil)
	status, body := readFramedTestResponse(t, reader)
	if status != http.StatusOK || string(body) != size+" "+size {
		t.Fatalf("response = %d %q", status, body)
	}
}

// Native forwards a body by its declared Content-Length, measured against the
// native runtime: a shorter declaration cuts the body, a longer one fails the
// fetch, and a request without one is sent chunked.
func TestFramedBodyAppliesDeclaredLength(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		fmt.Fprintf(w, "%d %v %s", r.ContentLength, r.TransferEncoding, body)
	}))
	defer upstream.Close()
	worker, conn, reader := dialFramedTestWorker(t, upstream.URL)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	body := []byte("0123456789abcdefghij")
	for _, test := range []struct {
		name    string
		headers [][2]string
		status  int
		want    string
	}{
		{"shorter", [][2]string{{"Content-Length", "10"}}, 200, "10 [] 0123456789"},
		{"absent", nil, 200, "-1 [chunked] 0123456789abcdefghij"},
		{"longer", [][2]string{{"Content-Length", "30"}}, 500, "user body write aborted: early end, expected 10 more bytes"},
		{"malformed", [][2]string{{"Content-Length", "+20"}}, 200, "20 [] 0123456789abcdefghij"},
		{"zero", [][2]string{{"Content-Length", "0"}}, 200, "0 [] "},
	} {
		// Every case shares the connection, so each must also consume its
		// whole body to keep the frame stream aligned.
		writeFramedTestRequest(t, conn, worker.ID, "http://public.test/upload", body, test.headers...)
		status, got := readFramedTestResponse(t, reader)
		if status != test.status || !strings.Contains(string(got), test.want) {
			t.Fatalf("%s: response = %d %q, want %d containing %q", test.name, status, got, test.status, test.want)
		}
		if test.status == 500 && !strings.Contains(string(got), "InvalidWorkerResponse") {
			t.Fatalf("%s: error = %q, want InvalidWorkerResponse", test.name, got)
		}
	}
}

// The engine writes a whole body before it reads the response. A worker that
// answers without reading a large upload must not stall that write.
func TestFramedBodyEarlyResponseDoesNotStallUpload(t *testing.T) {
	response := bytes.Repeat([]byte{'r'}, 4<<20)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/early" {
			w.Write(response)
			return
		}
		io.Copy(w, r.Body)
	}))
	defer upstream.Close()
	worker, conn, reader := dialFramedTestWorker(t, upstream.URL)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	upload := bytes.Repeat([]byte{'u'}, 8<<20)
	writeFramedTestRequest(t, conn, worker.ID, "http://public.test/early", upload, [2]string{"Content-Length", strconv.Itoa(len(upload))})
	status, got := readFramedTestResponse(t, reader)
	if status != http.StatusOK || !bytes.Equal(got, response) {
		t.Fatalf("early response = %d with %d bytes", status, len(got))
	}
	writeFramedTestRequest(t, conn, worker.ID, "http://public.test/echo", []byte("next"), [2]string{"Content-Length", "4"})
	if status, got := readFramedTestResponse(t, reader); status != http.StatusOK || string(got) != "next" {
		t.Fatalf("next response = %d %q", status, got)
	}
}
