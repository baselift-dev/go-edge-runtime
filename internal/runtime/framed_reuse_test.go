package runtime

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/iotest"
)

func writeFramedTestFrame(t *testing.T, w io.Writer, kind byte, payload []byte) {
	t.Helper()
	var header [5]byte
	binary.BigEndian.PutUint32(header[:4], uint32(1+len(payload)))
	header[4] = kind
	if _, err := w.Write(append(header[:], payload...)); err != nil {
		t.Fatal(err)
	}
}

// writeFramedTestMetadata writes a POST request frame whose body frames follow.
func writeFramedTestMetadata(t *testing.T, w io.Writer, worker, target string, headers ...[2]string) {
	t.Helper()
	var metadata bytes.Buffer
	metadata.Write(make([]byte, frameRequestHead))
	putU16 := func(offset int, value uint16) { binary.BigEndian.PutUint16(metadata.Bytes()[offset:], value) }
	putU32 := func(offset int, value uint32) { binary.BigEndian.PutUint32(metadata.Bytes()[offset:], value) }
	metadata.WriteString(worker)
	metadata.WriteString("POST")
	metadata.WriteString(target)
	for _, header := range headers {
		var lengths [6]byte
		binary.BigEndian.PutUint16(lengths[:2], uint16(len(header[0])))
		binary.BigEndian.PutUint32(lengths[2:], uint32(len(header[1])))
		metadata.Write(lengths[:])
		metadata.WriteString(header[0])
		metadata.WriteString(header[1])
	}
	putU16(0, uint16(len(worker)))
	putU16(2, uint16(len("POST")))
	putU32(4, uint32(len(target)))
	putU16(8, uint16(len(headers)))
	putU16(10, frameRequestHasBody)
	decoded, err := decodeFrameRequest(metadata.Bytes())
	if err != nil || decoded.worker != worker || decoded.method != "POST" || decoded.target != target {
		t.Fatalf("test request metadata decoded as %+v err=%v raw=%x", decoded, err, metadata.Bytes())
	}
	var frameHeader [4]byte
	binary.BigEndian.PutUint32(frameHeader[:], uint32(metadata.Len()))
	if _, err := w.Write(append(frameHeader[:], metadata.Bytes()...)); err != nil {
		t.Fatal(err)
	}
}

func writeFramedTestRequest(t *testing.T, w io.Writer, worker, target string, body []byte, headers ...[2]string) {
	t.Helper()
	writeFramedTestMetadata(t, w, worker, target, headers...)
	for len(body) > 0 {
		n := 256 << 10
		if n > len(body) {
			n = len(body)
		}
		writeFramedTestFrame(t, w, frameRequestBody, body[:n])
		body = body[n:]
	}
	writeFramedTestFrame(t, w, frameRequestEnd, nil)
}

func readFramedTestResponse(t *testing.T, r *bufio.Reader) (int, []byte) {
	t.Helper()
	var header [5]byte
	var status int
	var body bytes.Buffer
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			t.Fatal(err)
		}
		length := binary.BigEndian.Uint32(header[1:])
		payload := make([]byte, length+1)
		payload[0] = header[0]
		if _, err := io.ReadFull(r, payload[1:]); err != nil {
			t.Fatal(err)
		}
		if len(payload) == 0 {
			t.Fatal("empty framed response")
		}
		switch payload[0] {
		case frameResponse:
			if len(payload) < 3 {
				t.Fatal("short response metadata")
			}
			status = int(binary.BigEndian.Uint16(payload[1:3]))
		case frameBody:
			body.Write(payload[1:])
		case frameEnd:
			return status, body.Bytes()
		default:
			t.Fatalf("unexpected response frame %d", payload[0])
		}
	}
}

func TestFramedConnectionReuseLargeBody(t *testing.T) {
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	var requests atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Method; got != http.MethodPost {
			t.Errorf("method = %s", got)
		}
		// Without a declared length the body arrives chunked. net/http
		// otherwise discards an unknown-length body once a handler replies;
		// Deno.serve echoes it as native does.
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Error(err)
		}
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Errorf("copy request body: %v", err)
		}
	}))
	defer upstream.Close()
	worker, conn, reader := dialFramedTestWorker(t, upstream.URL)
	for i := 0; i < 8; i++ {
		writeFramedTestRequest(t, conn, worker.ID, "http://public.test/conformance/binary", payload)
		status, got := readFramedTestResponse(t, reader)
		if status != http.StatusOK {
			t.Fatalf("request %d status = %d", i, status)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("request %d body mismatch: got %d bytes", i, len(got))
		}
	}
	if got := requests.Load(); got != 8 {
		t.Fatalf("upstream requests = %d", got)
	}
}

// dialFramedTestWorker serves one framed connection for a user worker at
// upstream and returns the engine side after the handshake.
func dialFramedTestWorker(t *testing.T, upstream string) (*Worker, net.Conn, *bufio.Reader) {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	t.Cleanup(transport.CloseIdleConnections)
	m := &Manager{
		Config:        Config{Policy: "per_worker"},
		workers:       map[string]*Worker{},
		controlToken:  "test-token",
		transport:     transport,
		mainTransport: transport,
	}
	worker := &Worker{ID: "worker", Kind: "user", Address: upstream, Token: "worker-token", done: make(chan struct{})}
	m.workers[worker.ID] = worker
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			m.serveFramedConnection(conn)
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	reader := bufio.NewReader(conn)
	var handshake bytes.Buffer
	handshake.WriteString(frameMagic)
	handshake.WriteByte(frameVersion)
	var tokenLen [2]byte
	binary.BigEndian.PutUint16(tokenLen[:], uint16(len(m.controlToken)))
	handshake.Write(tokenLen[:])
	handshake.WriteString(m.controlToken)
	if _, err := conn.Write(handshake.Bytes()); err != nil {
		t.Fatal(err)
	}
	var handshakeHeader [5]byte
	if _, err := io.ReadFull(reader, handshakeHeader[:]); err != nil {
		t.Fatal(err)
	}
	handshakePayload := make([]byte, binary.BigEndian.Uint32(handshakeHeader[1:]))
	if _, err := io.ReadFull(reader, handshakePayload); err != nil {
		t.Fatal(err)
	}
	if handshakeHeader[0] != frameHandshake || string(handshakePayload) != "ok" {
		t.Fatalf("handshake response = kind=%d payload=%x", handshakeHeader[0], handshakePayload)
	}
	return worker, conn, reader
}

func TestReadSizedBody(t *testing.T) {
	for _, size := range []int{0, 1, 4096, 64 << 10} {
		want := bytes.Repeat([]byte("x"), size)
		got, err := readSizedBody(iotest.OneByteReader(bytes.NewReader(want)), int64(size))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("size %d: got %d bytes, err %v", size, len(got), err)
		}
	}
	if _, err := readSizedBody(iotest.ErrReader(io.ErrUnexpectedEOF), 10); err != io.ErrUnexpectedEOF {
		t.Fatalf("error not propagated: %v", err)
	}
}
