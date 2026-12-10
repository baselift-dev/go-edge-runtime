package runtime

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"testing"
)

func appendHeader(dst []byte, name, value string) []byte {
	start := len(dst)
	dst = append(dst, make([]byte, 6)...)
	binary.BigEndian.PutUint16(dst[start:start+2], uint16(len(name)))
	binary.BigEndian.PutUint32(dst[start+2:start+6], uint32(len(value)))
	dst = append(dst, name...)
	return append(dst, value...)
}

func TestDecodeBinaryFrameRequest(t *testing.T) {
	worker, method, target := "worker-id", "GET", "http://127.0.0.1:9000/hello?x=1"
	payload := make([]byte, frameRequestHead)
	binary.BigEndian.PutUint16(payload[0:2], uint16(len(worker)))
	binary.BigEndian.PutUint16(payload[2:4], uint16(len(method)))
	binary.BigEndian.PutUint32(payload[4:8], uint32(len(target)))
	binary.BigEndian.PutUint16(payload[8:10], 2)
	payload = append(payload, worker...)
	payload = append(payload, method...)
	payload = append(payload, target...)
	payload = appendHeader(payload, "accept", "*/*")
	payload = appendHeader(payload, "x-test", "binary")
	got, err := decodeFrameRequest(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.worker != "worker-id" || got.method != "GET" || got.target != "http://127.0.0.1:9000/hello?x=1" {
		t.Fatalf("request metadata: %+v", got)
	}
	if got.headers.Get("accept") != "*/*" || got.headers.Get("x-test") != "binary" {
		t.Fatalf("request headers: %+v", got.headers)
	}
}

func TestDecodeFramedRequestWithBodyFlag(t *testing.T) {
	worker, method, target := "worker-id", "POST", "http://127.0.0.1:9000/binary"
	payload := make([]byte, frameRequestHead)
	binary.BigEndian.PutUint16(payload[0:2], uint16(len(worker)))
	binary.BigEndian.PutUint16(payload[2:4], uint16(len(method)))
	binary.BigEndian.PutUint32(payload[4:8], uint32(len(target)))
	binary.BigEndian.PutUint16(payload[10:12], frameRequestHasBody)
	payload = append(payload, worker...)
	payload = append(payload, method...)
	payload = append(payload, target...)
	got, err := decodeFrameRequest(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !got.hasBody || got.worker != worker || got.method != method || got.target != target {
		t.Fatalf("request with body flag: %+v", got)
	}

	payload = append(payload, []byte("inline")...)
	binary.BigEndian.PutUint16(payload[10:12], frameRequestHasBody|frameRequestInlineBody)
	got, err = decodeFrameRequest(payload)
	if err != nil || !got.inlineBody || string(got.body) != "inline" {
		t.Fatalf("inline request body = %+v err=%v", got, err)
	}
}

func TestReadFramedRequestBody(t *testing.T) {
	var raw bytes.Buffer
	appendFrame := func(kind byte, body []byte) {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(1+len(body)))
		raw.Write(header[:])
		raw.WriteByte(kind)
		raw.Write(body)
	}
	appendFrame(frameRequestBody, []byte("one"))
	appendFrame(frameRequestBody, []byte("two"))
	appendFrame(frameRequestEnd, nil)
	body := newFramedBody()
	body.receive(bufio.NewReader(&raw))
	if err := body.wait(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(&framedBodyReader{body: body, limit: -1})
	if err != nil || string(got) != "onetwo" {
		t.Fatalf("body = %q err=%v", got, err)
	}
}

func readTestFrame(t *testing.T, r *bufio.Reader) (byte, []byte) {
	t.Helper()
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, binary.BigEndian.Uint32(header[1:]))
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatal(err)
	}
	return header[0], payload
}

func TestBinaryFrameResponseMetadataAndJSONBatch(t *testing.T) {
	var raw bytes.Buffer
	writer := bufio.NewWriter(&raw)
	response := newFrameResponseWriter(writer)
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Content-Length", "7")
	response.Header().Add("Set-Cookie", "a=1")
	response.WriteHeader(http.StatusOK)
	if _, err := response.Write([]byte(`{"a":`)); err != nil {
		t.Fatal(err)
	}
	if _, err := response.Write([]byte(`1}`)); err != nil {
		t.Fatal(err)
	}
	if err := response.finish(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(&raw)
	kind, metadata := readTestFrame(t, reader)
	if kind != frameResponse {
		t.Fatalf("metadata frame kind=%d", kind)
	}
	if binary.BigEndian.Uint16(metadata[:2]) != http.StatusOK ||
		binary.BigEndian.Uint16(metadata[2:4])&0x7fff != 3 ||
		binary.BigEndian.Uint16(metadata[2:4])&0x8000 == 0 {
		t.Fatalf("metadata header=%x", metadata[:4])
	}
	kind, body := readTestFrame(t, reader)
	if kind != frameBody || string(body) != `{"a":1}` {
		t.Fatalf("body frame kind=%d body=%q", kind, body)
	}
	kind, body = readTestFrame(t, reader)
	if kind != frameEnd || len(body) != 0 {
		t.Fatalf("end frame kind=%d body=%x", kind, body)
	}
}

func TestBinaryFrameResponseKeepsBinaryFramesSeparate(t *testing.T) {
	var raw bytes.Buffer
	writer := bufio.NewWriter(&raw)
	response := newFrameResponseWriter(writer)
	response.Header().Set("Content-Type", "application/octet-stream")
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write([]byte("one"))
	_, _ = response.Write([]byte("two"))
	if err := response.finish(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(&raw)
	_, _ = readTestFrame(t, reader)
	kind, first := readTestFrame(t, reader)
	if kind != frameBody || string(first) != "one" {
		t.Fatalf("first body: %d %q", kind, first)
	}
	kind, second := readTestFrame(t, reader)
	if kind != frameBody || string(second) != "two" {
		t.Fatalf("second body: %d %q", kind, second)
	}
	kind, _ = readTestFrame(t, reader)
	if kind != frameEnd {
		t.Fatalf("end kind=%d", kind)
	}
}
