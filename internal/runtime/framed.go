package runtime

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	frameMagic                = "GEF1"
	frameVersion              = 2 // v2 replaces JSON metadata with length-prefixed fields.
	frameHandshake            = 0
	frameResponse             = 1
	frameBody                 = 2
	frameEnd                  = 3
	frameRequestBody          = 4
	frameRequestEnd           = 5
	frameMaxPayload           = 1 << 20
	frameRequestBodyLimit     = 32 << 20
	frameRequestHasBody       = 1 << 0
	frameRequestInlineBody    = 1 << 1
	frameRequestHead          = 12 // worker u16, method u16, url u32, headers u16, flags u16
	frameResponseBufferedMask = 1 << 15
	finiteFrameRead           = 256 << 10
)

type frameRequest struct {
	// raw keeps the scratch payload alive while the zero-copy strings are used
	// by the synchronous worker dispatch. It is released before the next frame
	// is read into the connection buffer.
	raw        []byte
	worker     string
	method     string
	target     string
	headers    http.Header
	hasBody    bool
	inlineBody bool
	body       []byte
}

type frameResponseWriter struct {
	w            *bufio.Writer
	header       http.Header
	metadata     []byte
	bodyBuffer   []byte
	readBuffer   []byte
	bufferJSON   bool
	bufferedHint bool
	// remaining counts declared Content-Length bytes not yet written for a
	// bufferedHint response; flushes are deferred until it reaches zero.
	remaining    int64
	wroteHeader  bool
	status       int
	writeFailure error
}

func newFrameResponseWriter(w *bufio.Writer) *frameResponseWriter {
	return &frameResponseWriter{
		w:      w,
		header: make(http.Header, 8),
	}
}

func (w *frameResponseWriter) reset() {
	clear(w.header)
	w.wroteHeader = false
	w.status = 0
	w.writeFailure = nil
	w.bufferJSON = false
	w.bufferedHint = false
	w.remaining = 0
	w.bodyBuffer = w.bodyBuffer[:0]
}

func (w *frameResponseWriter) Header() http.Header { return w.header }

func (w *frameResponseWriter) WriteHeader(status int) {
	if w.wroteHeader || w.writeFailure != nil {
		return
	}
	w.wroteHeader = true
	w.status = status
	w.bufferJSON = strings.HasPrefix(strings.ToLower(w.header.Get("Content-Type")), "application/json")
	w.remaining, w.bufferedHint = smallContentLength(w.header)
	payload, err := w.encodeMetadata(status)
	if err != nil {
		w.writeFailure = err
		return
	}
	w.writeFailure = writeFrame(w.w, frameResponse, payload)
	// A small finite or batched JSON body follows immediately; sending the
	// metadata with it saves the engine a socket wakeup per response. Any
	// other response may stream, so its metadata is flushed now.
	if w.writeFailure == nil && !w.bufferJSON && !w.bufferedHint {
		w.writeFailure = w.w.Flush()
	}
}

func (w *frameResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.writeFailure != nil {
		return 0, w.writeFailure
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.bufferJSON && len(w.bodyBuffer)+len(p) <= frameMaxPayload {
		w.bodyBuffer = append(w.bodyBuffer, p...)
		return len(p), nil
	}
	if w.bufferJSON {
		if err := w.flushBufferedBody(); err != nil {
			w.writeFailure = err
			return 0, err
		}
		w.bufferJSON = false
	}
	written := len(p)
	for len(p) > 0 {
		chunk := p
		if len(chunk) > frameMaxPayload {
			chunk = chunk[:frameMaxPayload]
		}
		if err := writeFrame(w.w, frameBody, chunk); err != nil {
			w.writeFailure = err
			return 0, err
		}
		p = p[len(chunk):]
	}
	if w.bufferedHint {
		w.remaining -= int64(written)
		if w.remaining <= 0 {
			return written, nil // finish flushes the complete body with its end frame
		}
	}
	if err := w.w.Flush(); err != nil {
		w.writeFailure = err
		return 0, err
	}
	return written, nil
}

func (w *frameResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.writeFailure != nil {
		return 0, w.writeFailure
	}
	// Only finite bodies arrive here; streaming ones are written as read. A
	// read returns what the worker has sent so far, so a larger buffer only
	// merges bytes that are already waiting into fewer frames, each of which
	// costs the engine two socket reads, a buffer and a stream chunk.
	if cap(w.readBuffer) < finiteFrameRead {
		w.readBuffer = make([]byte, finiteFrameRead)
	}
	buffer := w.readBuffer[:finiteFrameRead]
	var total int64
	for {
		n, err := r.Read(buffer)
		if n > 0 {
			written, writeErr := w.Write(buffer[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
}

func (w *frameResponseWriter) flushBufferedBody() error {
	if len(w.bodyBuffer) == 0 {
		return nil
	}
	if err := writeFrame(w.w, frameBody, w.bodyBuffer); err != nil {
		return err
	}
	w.bodyBuffer = w.bodyBuffer[:0]
	return nil
}

func (w *frameResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	// A finite Response.json body is intentionally batched into one body
	// frame. Streaming media types never set bufferJSON and still flush here.
	if w.bufferJSON {
		return
	}
	if w.writeFailure == nil {
		w.writeFailure = w.w.Flush()
	}
}

func (w *frameResponseWriter) finish() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.writeFailure != nil {
		return w.writeFailure
	}
	if w.bufferJSON {
		if err := w.flushBufferedBody(); err != nil {
			return err
		}
		w.bufferJSON = false
	}
	if err := writeFrame(w.w, frameEnd, nil); err != nil {
		return err
	}
	return w.w.Flush()
}

func smallContentLength(header http.Header) (int64, bool) {
	value := header.Get("Content-Length")
	if value == "" {
		return 0, false
	}
	length, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || length < 0 || length > 256<<10 {
		return 0, false
	}
	return length, true
}

func (w *frameResponseWriter) encodeMetadata(status int) ([]byte, error) {
	count := 0
	size := 4
	for name, values := range w.header {
		for _, value := range values {
			if len(name) > 0xffff || len(value) > frameMaxPayload {
				return nil, errors.New("framed response header too large")
			}
			count++
			size += 2 + 4 + len(name) + len(value)
		}
	}
	if count > frameResponseBufferedMask-1 || size > frameMaxPayload {
		return nil, errors.New("framed response metadata too large")
	}
	if cap(w.metadata) < size {
		w.metadata = make([]byte, size)
	}
	payload := w.metadata[:size]
	binary.BigEndian.PutUint16(payload[0:2], uint16(status))
	headerCount := uint16(count)
	if w.bufferedHint {
		headerCount |= frameResponseBufferedMask
	}
	binary.BigEndian.PutUint16(payload[2:4], headerCount)
	offset := 4
	for name, values := range w.header {
		for _, value := range values {
			binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(name)))
			offset += 2
			binary.BigEndian.PutUint32(payload[offset:offset+4], uint32(len(value)))
			offset += 4
			offset += copy(payload[offset:], name)
			offset += copy(payload[offset:], value)
		}
	}
	return payload, nil
}

func writeFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > frameMaxPayload {
		return errors.New("framed payload too large")
	}
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readPayload(r *bufio.Reader, buffer []byte, length uint32) ([]byte, []byte, error) {
	if length > frameMaxPayload {
		return nil, buffer, errors.New("framed payload too large")
	}
	if cap(buffer) < int(length) {
		buffer = make([]byte, length)
	}
	buffer = buffer[:length]
	if _, err := io.ReadFull(r, buffer); err != nil {
		return nil, buffer, err
	}
	return buffer, buffer, nil
}

func (m *Manager) serveFramedListener(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-m.ctx.Done():
				return
			default:
			}
			continue
		}
		go m.serveFramedConnection(conn)
	}
}

// framedBody is a request body that the engine streams as frames after the
// request metadata. One goroutine receives the frames as they arrive, so the
// host forwards the body to the user worker while the upload is still in
// flight instead of after it. Receiving never waits for the forwarder: the
// engine writes the whole body before it reads the response, so a forward
// stalled by a worker that has already answered must not stop the drain.
// Received chunks are kept until the request is done, the same bound as
// receiving the whole body first, which also lets the transport rewind the
// body to retry a stale pooled connection.
type framedBody struct {
	mu       sync.Mutex
	cond     sync.Cond
	chunks   [][]byte
	size     int
	done     bool
	err      error
	finished chan struct{}
}

func newFramedBody() *framedBody {
	b := &framedBody{finished: make(chan struct{})}
	b.cond.L = &b.mu
	return b
}

// completeFramedBody wraps a body that arrived inside the request frame.
func completeFramedBody(data []byte) *framedBody {
	b := newFramedBody()
	if len(data) > 0 {
		b.chunks, b.size = [][]byte{data}, len(data)
	}
	b.done = true
	close(b.finished)
	return b
}

// receive reads body frames through the request end frame.
func (b *framedBody) receive(reader *bufio.Reader) {
	err := b.receiveFrames(reader)
	b.mu.Lock()
	b.done, b.err = true, err
	b.cond.Broadcast()
	b.mu.Unlock()
	close(b.finished)
}

func (b *framedBody) receiveFrames(reader *bufio.Reader) error {
	var header [5]byte
	for {
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(header[:4])
		if length < 1 || length > frameMaxPayload {
			return errors.New("invalid framed request body frame length")
		}
		switch header[4] {
		case frameRequestBody:
			// Only this goroutine writes size.
			if b.size+int(length-1) > frameRequestBodyLimit {
				return errors.New("framed request body is too large")
			}
			if length == 1 {
				continue
			}
			chunk := make([]byte, length-1)
			if _, err := io.ReadFull(reader, chunk); err != nil {
				return err
			}
			b.mu.Lock()
			b.chunks = append(b.chunks, chunk)
			b.size += len(chunk)
			b.cond.Broadcast()
			b.mu.Unlock()
		case frameRequestEnd:
			if length != 1 {
				return errors.New("invalid framed request end frame")
			}
			return nil
		default:
			return errors.New("unexpected framed request body frame")
		}
	}
}

// wait returns once the request end frame or a connection error is read.
func (b *framedBody) wait() error {
	<-b.finished
	return b.err
}

// framedBodyReader reads a framedBody from its start. A non-negative limit is
// the declared Content-Length, which native applies to the forwarded body: a
// longer body is cut at that length and a shorter one fails the request.
type framedBodyReader struct {
	body          *framedBody
	index, offset int
	read, limit   int64
}

func (r *framedBodyReader) Read(p []byte) (int, error) {
	if r.limit >= 0 {
		if r.read >= r.limit {
			return 0, io.EOF
		}
		if int64(len(p)) > r.limit-r.read {
			p = p[:r.limit-r.read]
		}
	}
	b := r.body
	b.mu.Lock()
	for r.index == len(b.chunks) && !b.done {
		b.cond.Wait()
	}
	if r.index == len(b.chunks) {
		err := b.err
		b.mu.Unlock()
		if err != nil {
			return 0, err
		}
		if r.limit >= 0 {
			return 0, &framedBodyShortError{missing: r.limit - r.read}
		}
		return 0, io.EOF
	}
	chunk := b.chunks[r.index]
	b.mu.Unlock()
	n := copy(p, chunk[r.offset:])
	r.offset += n
	r.read += int64(n)
	if r.offset == len(chunk) {
		r.index, r.offset = r.index+1, 0
	}
	return n, nil
}

func (r *framedBodyReader) Close() error { return nil }

// framedBodyShortError is a body that ended before its declared length, with
// native's message for the same failure.
type framedBodyShortError struct{ missing int64 }

func (e *framedBodyShortError) Error() string {
	return fmt.Sprintf("user body write aborted: early end, expected %d more bytes", e.missing)
}

// setFramedRequestBody forwards body with native's Content-Length rules: a
// declared length is authoritative and a request without one is sent chunked.
// A malformed or repeated declaration keeps the length actually received.
func setFramedRequestBody(req *http.Request, body *framedBody) error {
	limit := int64(-1)
	values := req.Header.Values("Content-Length")
	if declared, ok := declaredContentLength(values); ok {
		limit, req.ContentLength = declared, declared
	} else if len(values) == 0 {
		req.ContentLength = -1
	} else {
		if err := body.wait(); err != nil {
			return err
		}
		req.ContentLength = int64(body.size)
	}
	if req.ContentLength == 0 {
		req.Body = http.NoBody
		return nil
	}
	req.Body = &framedBodyReader{body: body, limit: limit}
	req.GetBody = func() (io.ReadCloser, error) {
		return &framedBodyReader{body: body, limit: limit}, nil
	}
	return nil
}

func declaredContentLength(values []string) (int64, bool) {
	if len(values) != 1 || values[0] == "" {
		return 0, false
	}
	for _, c := range values[0] {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(values[0], 10, 64)
	return n, err == nil
}

func (m *Manager) serveFramedConnection(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 16<<10)
	writer := bufio.NewWriterSize(conn, 16<<10)
	if err := m.readFrameHandshake(reader, writer); err != nil {
		return
	}
	response := newFrameResponseWriter(writer)
	var payloadBuffer []byte
	for {
		var size [4]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(size[:])
		if length < frameRequestHead || length > frameMaxPayload {
			return
		}
		payload, nextBuffer, err := readPayload(reader, payloadBuffer, length)
		payloadBuffer = nextBuffer
		if err != nil {
			return
		}
		m.framedRequests.Add(1)
		input, err := decodeFrameRequest(payload)
		if err != nil {
			return
		}
		var body *framedBody
		if input.inlineBody {
			body = completeFramedBody(input.body)
		} else if input.hasBody {
			// Metadata strings alias payloadBuffer, which body frames never
			// touch, so they stay valid while the body streams in.
			body = newFramedBody()
			go body.receive(reader)
		}
		response.reset()
		err = m.serveFramedRequest(response, input, body)
		if body != nil {
			// The next request frame follows this body on the connection.
			if body.wait() != nil {
				return
			}
			m.framedBodyRequests.Add(1)
			m.framedBodyBytes.Add(uint64(body.size))
		}
		if err != nil {
			return
		}
	}
}

func (m *Manager) readFrameHandshake(reader *bufio.Reader, writer *bufio.Writer) error {
	var prefix [7]byte
	if _, err := io.ReadFull(reader, prefix[:]); err != nil {
		return err
	}
	if string(prefix[:4]) != frameMagic || prefix[4] != frameVersion {
		return errors.New("unsupported framed protocol")
	}
	tokenLength := binary.BigEndian.Uint16(prefix[5:])
	if tokenLength == 0 || tokenLength > 1024 {
		return errors.New("invalid framed token")
	}
	token := make([]byte, tokenLength)
	if _, err := io.ReadFull(reader, token); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(token, []byte(m.controlToken)) != 1 {
		return errors.New("invalid framed token")
	}
	if err := writeFrame(writer, frameHandshake, []byte("ok")); err != nil {
		return err
	}
	return writer.Flush()
}

func decodeFrameRequest(payload []byte) (frameRequest, error) {
	if len(payload) < frameRequestHead {
		return frameRequest{}, errors.New("short framed request")
	}
	workerLength := int(binary.BigEndian.Uint16(payload[0:2]))
	methodLength := int(binary.BigEndian.Uint16(payload[2:4]))
	urlLength := int(binary.BigEndian.Uint32(payload[4:8]))
	headerCount := int(binary.BigEndian.Uint16(payload[8:10]))
	flags := binary.BigEndian.Uint16(payload[10:12])
	validFlags := uint16(frameRequestHasBody | frameRequestInlineBody)
	if flags&^validFlags != 0 || flags&frameRequestInlineBody != 0 && flags&frameRequestHasBody == 0 {
		return frameRequest{}, errors.New("invalid framed request flags")
	}
	offset := frameRequestHead
	readString := func(length int) (string, error) {
		if length < 0 || length > len(payload)-offset {
			return "", errors.New("truncated framed request")
		}
		value := frameString(payload[offset : offset+length])
		offset += length
		return value, nil
	}
	worker, err := readString(workerLength)
	if err != nil {
		return frameRequest{}, err
	}
	method, err := readString(methodLength)
	if err != nil {
		return frameRequest{}, err
	}
	target, err := readString(urlLength)
	if err != nil {
		return frameRequest{}, err
	}
	if worker == "" || method == "" || target == "" || headerCount > 4096 {
		return frameRequest{}, errors.New("invalid framed request metadata")
	}
	headers := make(http.Header, headerCount)
	for i := 0; i < headerCount; i++ {
		if len(payload)-offset < 6 {
			return frameRequest{}, errors.New("truncated framed header")
		}
		nameLength := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
		offset += 2
		valueLength := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		name, err := readString(nameLength)
		if err != nil {
			return frameRequest{}, err
		}
		value, err := readString(valueLength)
		if err != nil {
			return frameRequest{}, err
		}
		headers.Add(name, value)
	}
	inlineBody := flags&frameRequestInlineBody != 0
	var body []byte
	if inlineBody {
		body = append([]byte(nil), payload[offset:]...)
		offset = len(payload)
	}
	if offset != len(payload) {
		return frameRequest{}, errors.New("trailing framed request data")
	}
	return frameRequest{
		raw: payload, worker: worker, method: method, target: target,
		headers: headers, hasBody: flags&frameRequestHasBody != 0,
		inlineBody: inlineBody, body: body,
	}, nil
}

// frameString intentionally aliases the connection scratch payload. The
// caller must retain that payload until the synchronous dispatch completes;
// serveFramedConnection does not refill it until serveFramedRequest returns.
func frameString(value []byte) string {
	if len(value) == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(value), len(value))
}

func (m *Manager) serveFramedRequest(out *frameResponseWriter, input frameRequest, body *framedBody) error {
	req, err := http.NewRequestWithContext(context.Background(), input.method, input.target, nil)
	if err != nil {
		return err
	}
	parsed := req.URL
	if parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("invalid framed URL")
	}
	req.Header = input.headers
	if body != nil {
		if err := setFramedRequestBody(req, body); err != nil {
			return err
		}
	}
	if input.worker == frameControlWorker {
		return m.serveFramedControl(out, req)
	}

	m.mu.Lock()
	worker := m.workers[input.worker]
	earlyDropped := worker == nil && m.wasEarlyDroppedLocked(input.worker, time.Now())
	m.mu.Unlock()
	if worker == nil {
		if earlyDropped {
			apiError(out, http.StatusServiceUnavailable, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
		} else {
			apiError(out, http.StatusServiceUnavailable, "InvalidWorkerResponse", errors.New("user worker not available"))
		}
		return out.finish()
	}
	if worker.retired.Load() {
		apiError(out, http.StatusServiceUnavailable, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
		return out.finish()
	}
	if m.Config.Policy != "per_worker" {
		timer := time.NewTimer(m.Config.RequestWait)
		select {
		case worker.serial <- struct{}{}:
			if !timer.Stop() {
				<-timer.C
			}
			defer func() { <-worker.serial }()
		case <-timer.C:
			apiError(out, http.StatusGatewayTimeout, "WorkerRequestIdleTimeout", errors.New("worker acquisition timed out"))
			return out.finish()
		}
		if worker.retired.Load() {
			apiError(out, http.StatusServiceUnavailable, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
			return out.finish()
		}
	}
	m.proxyWithParsedOriginal(out, req, worker, input.target, parsed)
	if m.Config.Policy == "oneshot" {
		m.stopWorker(worker, "EarlyDrop")
	} else {
		m.workerIdle(worker)
	}
	return out.finish()
}

// frameControlWorker addresses the main worker's control RPCs over its framed
// connection instead of a worker ID (always a UUID). The connection handshake
// already proved the control token, so these requests carry main-worker
// authority. Per-request userWorkers.create() then costs one native frame
// round trip instead of an HTTP fetch through the engine.
const frameControlWorker = "_control"

func (m *Manager) serveFramedControl(out *frameResponseWriter, req *http.Request) error {
	switch {
	case req.URL.Path == "/workers" && req.Method == http.MethodPost,
		req.URL.Path == "/cleanup" && req.Method == http.MethodPost,
		(req.URL.Path == "/metrics" || req.URL.Path == "/memory") && req.Method == http.MethodGet:
		req.Header.Set(authHeader, m.controlToken)
		m.controlHandler(out, req)
	default:
		http.NotFound(out, req)
	}
	return out.finish()
}

func framedURL(listener net.Listener) string {
	if listener == nil {
		return ""
	}
	if addr, ok := listener.Addr().(*net.UnixAddr); ok {
		return "unix://" + addr.Name
	}
	return "tcp://" + listener.Addr().String()
}

// The framed listener and the main worker's HTTP listener only ever connect
// the host and its main worker, which run under the same UID. Both use Unix
// sockets in directories only that UID can enter: user workers run as
// edgeWorkerUID under the loopback policy and cannot reach them, and every
// request skips the TCP and netfilter work of a loopback connection.
// sun_path holds 108 bytes including the terminating NUL; a longer state
// directory keeps loopback TCP.
const maxUnixSocketPath = 107

func privateSocketPath(dir, name string) string {
	path := filepath.Join(dir, name)
	if len(path) > maxUnixSocketPath {
		return ""
	}
	return path
}

func listenFramed(stateDir string) (net.Listener, error) {
	dir := filepath.Join(stateDir, "sockets")
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	if path := privateSocketPath(dir, "frame"); path != "" {
		return net.Listen("unix", path)
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

var _ http.ResponseWriter = (*frameResponseWriter)(nil)
var _ http.Flusher = (*frameResponseWriter)(nil)
var _ io.ReaderFrom = (*frameResponseWriter)(nil)
