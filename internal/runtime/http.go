package runtime

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const authHeader = "X-Go-Edge-Token"
const urlHeader = "X-Go-Edge-URL"
const errorHeader = "X-Go-Edge-Error"
const originalURLHeader = "X-Go-Edge-Original-URL"

// connectionHeader carries the client's Connection header across a pooled
// worker hop. Workers still observe it as "connection"; forwarding it as-is
// would make the worker close the pooled connection after each response.
const connectionHeader = "X-Go-Edge-Connection"

// Small finite responses are buffered before the first write so the loopback
// control hop can send headers and body together. Streaming and large bodies
// keep the existing incremental path.
const smallFiniteProxyBodyLimit = 256 << 10

var proxyStreamBufferPool = sync.Pool{
	New: func() any { return make([]byte, 32*1024) },
}

type workerProxy struct {
	handler      *httputil.ReverseProxy
	targetScheme string
	targetHost   string
	transport    *http.Transport
	idle         time.Duration
}

// The length lets the framed writer send a control reply with its metadata in
// one frame batch, which the engine reads with a single op.
func jsonResponse(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(status)
		return
	}
	body = append(body, '\n')
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
func apiError(w http.ResponseWriter, status int, name string, err error) {
	w.Header().Set(errorHeader, name)
	jsonResponse(w, status, map[string]string{"name": name, "message": err.Error()})
}

func admissionError(w http.ResponseWriter, r *http.Request, status int, name string, err error) {
	payload, marshalErr := json.Marshal(map[string]string{"name": name, "message": err.Error()})
	if marshalErr != nil {
		apiError(w, status, name, err)
		return
	}
	payload = append(payload, '\n')
	w.Header().Set(errorHeader, name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	_, _ = w.Write(payload)
	// Let the engine observe the typed rejection before it finishes uploading.
	// Its adapter then cancels the upload, allowing this drain to reach EOF
	// without net/http closing a live Deno body resource at handler return.
	_ = http.NewResponseController(w).Flush()
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
	}
}

func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.received.Add(1)
	defer m.handled.Add(1)
	if m.main == nil || m.main.retired.Load() {
		jsonResponse(w, 503, map[string]string{"msg": "main worker is not available"})
		return
	}
	r.Header.Del(authHeader)
	r.Header.Del(urlHeader)
	m.proxy(w, r, m.main, "")
}

type createdWorker struct {
	Key    string `json:"key"`
	Reused bool   `json:"reused"`
}

func (m *Manager) createWorkerHandler(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
	if err != nil {
		apiError(w, 400, "InvalidWorkerCreation", err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.Config.RequestWait)
	defer cancel()
	ctx = withPendingAdmission(ctx)
	if service, ok := m.createReuse.service(payload); ok {
		if worker := m.reusePooled(ctx, service); worker != nil {
			jsonResponse(w, 200, createdWorker{worker.ID, true})
			return
		}
	}
	var o WorkerOptions
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		apiError(w, 400, "InvalidWorkerCreation", err)
		return
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		apiError(w, 400, "InvalidWorkerCreation", errors.New("expected one JSON object"))
		return
	}
	worker, reused, err := m.create(ctx, o)
	if err != nil {
		apiError(w, 500, "InvalidWorkerCreation", err)
		return
	}
	if o.ServicePath != "" && !o.ForceCreate {
		if service, err := filepath.Abs(o.ServicePath); err == nil {
			m.createReuse.remember(payload, service)
		}
	}
	jsonResponse(w, 200, createdWorker{worker.ID, reused})
}

func (m *Manager) controlHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/s3" {
		m.s3Handler(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/onnx/") || strings.HasPrefix(r.URL.Path, "/ai/") {
		m.inferenceHandler(w, r)
		return
	}
	auth := r.Header.Get(authHeader)
	if r.URL.Path == "/worker-boot" && r.Method == "POST" {
		m.mu.Lock()
		worker := m.workers[r.Header.Get("X-Go-Edge-Worker")]
		m.mu.Unlock()
		if worker == nil || worker.resources == nil || subtle.ConstantTimeCompare([]byte(auth), []byte(worker.Token)) != 1 {
			http.Error(w, "Unauthorized", 401)
			return
		}
		if err := worker.resourceReady(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		worker.bootOnce.Do(func() {
			paused := worker.inspector != nil && worker.inspector.mode != "inspect"
			m.finishWorkerBoot(worker, !paused)
			close(worker.bootReady)
		})
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// WebSocket API cannot supply headers. Tokens are accepted only on the
	// private loopback control listener and are never emitted in access logs.
	if auth == "" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		auth = r.URL.Query().Get("token")
	}
	if r.URL.Path == "/outbound-check" && r.Method == "POST" {
		m.mu.Lock()
		worker := m.workers[r.Header.Get("X-Go-Edge-Worker")]
		m.mu.Unlock()
		if worker == nil || subtle.ConstantTimeCompare([]byte(auth), []byte(worker.Token)) != 1 {
			http.Error(w, "Unauthorized", 401)
			return
		}
		var input struct {
			URL   string `json:"url"`
			Trace string `json:"trace"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&input); err != nil {
			http.Error(w, "Invalid request", 400)
			return
		}
		key := ""
		if worker.Options.TraceRateLimitOptions != nil {
			key = worker.Options.TraceRateLimitOptions.Key
		}
		allowed, retry := m.rateLimits.check(worker.rateRules, key, input.URL, input.Trace)
		jsonResponse(w, 200, map[string]any{"allowed": allowed, "retryAfterMs": retry})
		return
	}
	mainAuth := subtle.ConstantTimeCompare([]byte(auth), []byte(m.controlToken)) == 1
	eventAuth := subtle.ConstantTimeCompare([]byte(auth), []byte(m.eventToken)) == 1
	if !mainAuth && !eventAuth {
		http.Error(w, "Unauthorized", 401)
		return
	}
	if r.URL.Path == "/events" && eventAuth {
		if r.Method != "GET" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		if ev, ok := m.events.pop(r.Context()); ok {
			jsonResponse(w, 200, ev)
		} else {
			w.WriteHeader(204)
		}
		return
	}
	if !mainAuth {
		http.Error(w, "Forbidden", 403)
		return
	}
	switch {
	case r.URL.Path == "/workers" && r.Method == "POST":
		m.createWorkerHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/workers/"):
		// Admission failures can race a streaming request body. Without full
		// duplex mode net/http implicitly drains or closes that body as this
		// handler returns, which tears down Deno's upload resource before the
		// typed WorkerAlreadyRetired response reaches the main worker.
		_ = http.NewResponseController(w).EnableFullDuplex()
		id := strings.TrimPrefix(r.URL.Path, "/workers/")
		m.mu.Lock()
		worker := m.workers[id]
		earlyDropped := worker == nil && m.wasEarlyDroppedLocked(id, time.Now())
		m.mu.Unlock()
		if worker == nil {
			if earlyDropped {
				admissionError(w, r, 503, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
				return
			}
			admissionError(w, r, 503, "InvalidWorkerResponse", errors.New("user worker not available"))
			return
		}
		if worker.retired.Load() {
			admissionError(w, r, 503, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
			return
		}
		if m.Config.Policy != "per_worker" {
			select {
			case worker.serial <- struct{}{}:
				defer func() { <-worker.serial }()
			case <-r.Context().Done():
				return
			case <-time.After(m.Config.RequestWait):
				admissionError(w, r, 504, "WorkerRequestIdleTimeout", errors.New("worker acquisition timed out"))
				return
			}
			if worker.retired.Load() {
				admissionError(w, r, 503, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
				return
			}
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			var headers [][2]string
			if encoded := r.URL.Query().Get("headers"); encoded != "" {
				if err := json.Unmarshal([]byte(encoded), &headers); err != nil {
					http.Error(w, "Invalid WebSocket headers", 400)
					return
				}
				for _, header := range headers {
					switch strings.ToLower(header[0]) {
					case "connection", "upgrade", "host", "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", strings.ToLower(authHeader), strings.ToLower(urlHeader):
						continue
					}
					r.Header.Set(header[0], header[1])
				}
			}
		}
		original := r.Header.Get(urlHeader)
		if original == "" {
			original = r.URL.Query().Get("url")
		}
		m.proxy(w, r, worker, original)
		if m.Config.Policy == "oneshot" {
			m.stopWorker(worker, "EarlyDrop")
		} else {
			m.workerIdle(worker)
		}
	case r.URL.Path == "/cleanup" && r.Method == "POST":
		var body struct {
			TimeoutMs    uint64 `json:"timeoutMs"`
			ForcePending bool   `json:"forcePending"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, "Invalid body", 400)
			return
		}
		// Saturate beyond Go's duration range instead of wrapping into a
		// negative deadline. The native usize millisecond range is wider.
		timeout := time.Duration(1<<63 - 1)
		if body.TimeoutMs <= uint64(timeout/time.Millisecond) {
			timeout = time.Duration(body.TimeoutMs) * time.Millisecond
		}
		jsonResponse(w, 200, m.cleanupWithOptions(r.Context(), timeout, body.ForcePending))
	case r.URL.Path == "/metrics" && r.Method == "GET":
		jsonResponse(w, 200, m.metrics())
	case r.URL.Path == "/memory" && r.Method == "GET":
		m.mu.Lock()
		stats := map[string]any{}
		for id, worker := range m.workers {
			if worker.Kind == "user" {
				worker.mu.Lock()
				stats[id] = map[string]any{"servicePath": worker.Service, "stats": worker.heapStatisticsLocked()}
				worker.mu.Unlock()
			}
		}
		m.mu.Unlock()
		jsonResponse(w, 200, stats)
	default:
		http.NotFound(w, r)
	}
}

func (m *Manager) metrics() map[string]any {
	compiled := m.compiledMetrics()
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for _, w := range m.workers {
		if w.Kind == "user" && !w.retired.Load() {
			active++
		}
	}
	stats := func(w *Worker) any {
		if w == nil {
			return nil
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.stats
	}
	workerRoundTrips := m.workerRoundTripCount.Load()
	workerRoundTripAverage := float64(0)
	if workerRoundTrips > 0 {
		workerRoundTripAverage = float64(m.workerRoundTripNanos.Load()) / float64(workerRoundTrips) / 1e6
	}
	return map[string]any{
		"framedTransportEnabled": m.framedTransport,
		"activeUserWorkersCount": active, "retiredUserWorkersCount": m.retired.Load(),
		"receivedRequestsCount": m.received.Load(), "handledRequestsCount": m.handled.Load(),
		"workerRoundTripCount": workerRoundTrips, "workerRoundTripAverageMs": workerRoundTripAverage, "workerTransportResetCount": m.workerTransportResets.Load(),
		"framedRequests": m.framedRequests.Load(), "framedBodyRequests": m.framedBodyRequests.Load(), "framedBodyBytes": m.framedBodyBytes.Load(),
		"prewarmedWorkers": len(m.standbys), "prewarmLaunches": m.prewarmLaunches.Load(), "prewarmHits": m.prewarmHits.Load(), "prewarmDiscards": m.prewarmDiscards.Load(),
		"mainWorkerHeapStats": stats(m.main), "eventWorkerHeapStats": stats(m.event), "compiledCache": compiled,
	}
}

func (m *Manager) proxy(out http.ResponseWriter, in *http.Request, w *Worker, original string) {
	m.proxyWithParsedOriginal(out, in, w, original, nil)
}

func (m *Manager) proxyWithParsedOriginal(out http.ResponseWriter, in *http.Request, w *Worker, original string, parsedOriginal *url.URL) {
	// The upstream may start responding before Transport finishes reading the
	// inbound request body. Disable net/http's implicit body drain, which races
	// that reader on HTTP/1 and can close an in-flight upstream response.
	_ = http.NewResponseController(out).EnableFullDuplex()
	// Admit requests atomically with optional idle retirement. A query may
	// have observed idle before this request reached the host. Main workers are
	// never idle-pool candidates, so their hot path only needs atomic state.
	if w.Kind == "main" {
		if w.retired.Load() {
			admissionError(out, in, 503, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
			return
		}
		w.active.Add(1)
	} else {
		m.mu.Lock()
		if w.retired.Load() {
			// A create→fetch lease belongs to this attempted admission. Consume
			// it even when the worker lost the race, so a retry gets a fresh lease.
			consumePendingAdmission(w)
			m.mu.Unlock()
			admissionError(out, in, 503, "WorkerAlreadyRetired", errors.New("request cannot be handled because the worker has already retired"))
			return
		}
		w.active.Add(1)
		w.activityEpoch++
		// Transfer the create→fetch lease into active admission while holding
		// Manager.mu. Idle cleanup cannot observe a zero-active, zero-lease gap.
		consumePendingAdmission(w)
		m.mu.Unlock()
	}
	defer func() {
		w.active.Add(-1)
		if w.Kind == "user" {
			w.lastUsed.Store(time.Now().UnixNano())
			if m.Config.Policy == "per_request" {
				w.resetWallDeadline(time.Now())
			}
		}
	}()
	if w.addressReady != nil {
		select {
		case <-w.addressReady:
		default:
			var deadline <-chan time.Time
			if m.Config.UserIdle > 0 {
				timer := time.NewTimer(m.Config.UserIdle)
				defer timer.Stop()
				deadline = timer.C
			}
			select {
			case <-w.addressReady:
			case <-w.done:
				if failure := w.runtimeFailure(); failure != "" && w.runtimeBooted() && !w.stopping.Load() {
					apiError(out, 500, "InvalidWorkerResponse", errors.New(failure))
				} else {
					apiError(out, 502, "WorkerRequestCancelled", errors.New("request has been cancelled by supervisor"))
				}
				return
			case <-in.Context().Done():
				return
			case <-deadline:
				apiError(out, 504, "WorkerRequestIdleTimeout", errors.New("request timed out"))
				return
			}
		}
	}
	if w.Kind == "user" && m.Config.Policy != "per_worker" {
		cpu, _ := w.cpuAndRSS()
		w.cpuBaseline.Store(cpu)
	}
	transport := m.transport
	idle := m.Config.UserIdle
	if w.Kind == "main" {
		transport = m.mainTransport
		idle = m.Config.MainIdle
	}
	proxy, err := m.cachedProxy(w, transport, idle)
	if err != nil {
		http.Error(out, "Invalid worker address", 502)
		return
	}
	if original != "" {
		originalURL := parsedOriginal
		if originalURL == nil {
			var parseErr error
			originalURL, parseErr = url.Parse(original)
			if parseErr != nil {
				http.Error(out, "Invalid request URL", 400)
				return
			}
		}
		if originalURL.Host == "" || (originalURL.Scheme != "http" && originalURL.Scheme != "https") {
			http.Error(out, "Invalid request URL", 400)
			return
		}
		parsedOriginal = originalURL
	}
	// Only the fast path below may set the private Connection carrier.
	in.Header.Del(connectionHeader)
	if !strings.EqualFold(in.Header.Get("Upgrade"), "websocket") &&
		((w.Kind == "main" && original == "") || (w.Kind == "user" && original != "")) {
		m.fastWorkerProxy(out, in, w, proxy, original, parsedOriginal)
		return
	}
	// WebSocket and other exceptional requests retain the cached ReverseProxy
	// path; only its internal URL override is needed there.
	in.Header.Del(originalURLHeader)
	if original != "" {
		in.Header.Set(originalURLHeader, original)
	}
	proxy.ServeHTTP(out, in)
}

func (m *Manager) cachedProxy(w *Worker, transport *http.Transport, idle time.Duration) (*httputil.ReverseProxy, error) {
	// Proxy construction is immutable after publication. Keep the mutex only
	// on the cold initialization race; every reused worker request takes the
	// atomic read path and avoids serializing the hot dispatch path.
	if cached := w.proxy.Load(); cached != nil {
		return cached.handler, nil
	}
	w.proxyMu.Lock()
	defer w.proxyMu.Unlock()
	if cached := w.proxy.Load(); cached != nil {
		return cached.handler, nil
	}
	target, err := url.Parse(w.Address)
	if err != nil {
		return nil, err
	}
	if target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, errors.New("invalid worker address")
	}
	targetScheme, targetHost := target.Scheme, target.Host
	flushInterval := time.Duration(-1)
	if w.Kind == "main" {
		// Main-worker responses are normally finite HTTP responses. Avoid a
		// syscall-level flush for every small upstream write; user workers keep
		// native's immediate streaming behavior below.
		flushInterval = 0
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = targetScheme
			pr.Out.URL.Host = targetHost
			original := pr.In.Header.Get(originalURLHeader)
			if original == "" {
				// Native's worker HTTP adapter uses http:// for public transports.
				original = "http://" + pr.In.Host + pr.In.URL.RequestURI()
				pr.Out.URL.Path = pr.In.URL.Path
				pr.Out.URL.RawPath = pr.In.URL.RawPath
				pr.Out.URL.RawQuery = pr.In.URL.RawQuery
				pr.Out.URL.ForceQuery = pr.In.URL.ForceQuery
				pr.Out.Host = pr.In.Host
			} else if originalURL, parseErr := url.Parse(original); parseErr == nil {
				pr.Out.URL.Path = originalURL.Path
				pr.Out.URL.RawPath = originalURL.RawPath
				pr.Out.URL.RawQuery = originalURL.RawQuery
				pr.Out.URL.ForceQuery = originalURL.ForceQuery
				pr.Out.Host = originalURL.Host
			}
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if values, ok := pr.In.Header[name]; ok {
					pr.Out.Header[name] = append([]string(nil), values...)
				}
			}
			pr.Out.Header.Set(authHeader, w.Token)
			pr.Out.Header.Set(urlHeader, original)
			pr.Out.Header.Del(originalURLHeader)
		}, Transport: transport, FlushInterval: flushInterval,
		ErrorHandler: func(rw http.ResponseWriter, r *http.Request, e error) {
			name := "WorkerRequestCancelled"
			status := http.StatusBadGateway
			if failure := w.runtimeFailure(); failure != "" && w.runtimeBooted() && !w.stopping.Load() {
				name = "InvalidWorkerResponse"
				status = http.StatusInternalServerError
				e = errors.New(failure)
			}
			if w.Kind == "user" && w.stopping.Load() {
				e = errors.New("request has been cancelled by supervisor")
			} else if errors.Is(e, context.DeadlineExceeded) || strings.Contains(e.Error(), "timeout") {
				name = "WorkerRequestIdleTimeout"
				status = 504
			}
			// Native's public main-worker adapter emits a bare 504 when no
			// response headers arrive before its idle deadline. User-worker
			// failures still cross the private API as a named error so the main
			// function can observe WorkerRequestIdleTimeout.
			if w.Kind == "main" && name == "WorkerRequestIdleTimeout" {
				rw.WriteHeader(status)
				return
			}
			apiError(rw, status, name, e)
		},
		ModifyResponse: func(resp *http.Response) error {
			if idle > 0 && resp.StatusCode != 101 {
				resp.Body = &idleBody{ReadCloser: resp.Body, timeout: idle}
			}
			resp.Header.Del(authHeader)
			resp.Header.Del(urlHeader)
			// This header is the private control protocol's typed-error channel.
			// Admission and transport errors are emitted before ReverseProxy or by
			// ErrorHandler. A response that reached ModifyResponse came from user
			// code, which must not be able to forge WorkerAlreadyRetired and make
			// a main worker replay a request after user-visible side effects.
			if w.Kind == "user" {
				resp.Header.Del(errorHeader)
			}
			// Native UserWorker.fetch discards redirect bodies, including 301/302.
			if w.Kind == "user" && (resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308) {
				resp.Body.Close()
				resp.Body = http.NoBody
				resp.ContentLength = 0
				resp.Header.Set("Content-Length", strconv.Itoa(0))
			}
			return nil
		},
	}
	w.proxy.Store(&workerProxy{handler: proxy, targetScheme: targetScheme, targetHost: targetHost, transport: transport, idle: idle})
	return proxy, nil
}

// readSizedBody reads a body of known length to EOF in one allocation. The
// spare byte lets the final Read report EOF, so the transport can reuse the
// connection, without io.ReadAll's grow-and-copy steps.
func readSizedBody(r io.Reader, length int64) ([]byte, error) {
	body := make([]byte, 0, length+1)
	for {
		n, err := r.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if err == io.EOF {
			return body, nil
		}
		if err != nil {
			return body, err
		}
		if len(body) == cap(body) {
			// The worker sent more than its Content-Length; the transport
			// rejects that, but keep reading so the error surfaces from it.
			body = append(body, 0)[:len(body)]
		}
	}
}

func (m *Manager) fastWorkerProxy(out http.ResponseWriter, in *http.Request, w *Worker, cached *httputil.ReverseProxy, original string, parsedOriginal *url.URL) {
	p := w.proxy.Load()
	if p == nil || p.transport == nil {
		cached.ServeHTTP(out, in)
		return
	}
	// The public request is no longer used after this fast path returns. Reuse
	// its object and header map in place, copying only the URL value that must
	// be rewritten for the worker transport. This avoids per-request Request,
	// context, header and trailer clones on the hot POST path.
	req := in
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	originalURL := original
	if originalURL == "" {
		originalURL = "http://" + req.Host + req.URL.RequestURI()
	}
	urlCopy := *req.URL
	req.URL = &urlCopy
	req.RequestURI = ""
	req.URL.Scheme = p.targetScheme
	req.URL.Host = p.targetHost
	if original != "" {
		parsed := parsedOriginal
		if parsed == nil {
			parsed, _ = url.Parse(original)
		}
		req.URL.Path = parsed.Path
		req.URL.RawPath = parsed.RawPath
		req.URL.RawQuery = parsed.RawQuery
		req.URL.ForceQuery = parsed.ForceQuery
		req.Host = parsed.Host
	}
	req.Header.Set(authHeader, w.Token)
	req.Header.Set(urlHeader, originalURL)
	req.Header.Del(originalURLHeader)
	if values, ok := req.Header["Connection"]; ok {
		req.Header[connectionHeader] = values
		delete(req.Header, "Connection")
	}
	// The public server captured the client's keep-alive choice when it read
	// the request; this hop always keeps its pooled worker connection.
	req.Close = false
	started := time.Now()
	resp, err := p.transport.RoundTrip(req)
	m.workerRoundTripCount.Add(1)
	m.workerRoundTripNanos.Add(uint64(time.Since(started)))
	if err != nil {
		if isWorkerTransportReset(err) {
			m.noteWorkerTransportReset(w, req, err, started)
		}
		m.proxyError(out, w, err)
		return
	}
	defer resp.Body.Close()
	if w.Kind == "user" {
		resp.Header.Del(errorHeader)
		if resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect {
			resp.Body.Close()
			resp.Body = http.NoBody
			resp.ContentLength = 0
			resp.Header.Set("Content-Length", "0")
		}
	}
	for name, values := range resp.Header {
		if strings.EqualFold(name, authHeader) || strings.EqualFold(name, urlHeader) {
			continue
		}
		// The response is owned by this request until the body is closed; the
		// transport will not mutate its header values after RoundTrip returns.
		// Reuse the value slices instead of copying every JSON response header.
		out.Header()[name] = values
	}
	if p.idle > 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &idleBody{ReadCloser: resp.Body, timeout: p.idle}
	}
	streaming := responseNeedsStreaming(resp)
	if resp.ContentLength >= 0 && len(resp.TransferEncoding) == 0 && out.Header().Get("Content-Length") == "" {
		out.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	if req.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		out.WriteHeader(resp.StatusCode)
		return
	}
	if !streaming && resp.ContentLength >= 0 && resp.ContentLength <= smallFiniteProxyBodyLimit {
		body, readErr := readSizedBody(resp.Body, resp.ContentLength)
		if readErr != nil {
			return
		}
		out.WriteHeader(resp.StatusCode)
		_, _ = out.Write(body)
		return
	}
	out.WriteHeader(resp.StatusCode)
	if !streaming {
		_, _ = io.Copy(out, resp.Body)
		return
	}
	controller := http.NewResponseController(out)
	buffer := proxyStreamBufferPool.Get().([]byte)
	defer proxyStreamBufferPool.Put(buffer)
	for {
		n, readErr := resp.Body.Read(buffer)
		if n > 0 {
			if _, writeErr := out.Write(buffer[:n]); writeErr != nil {
				return
			}
			_ = controller.Flush()
		}
		if readErr != nil {
			return
		}
	}
}

func responseNeedsStreaming(resp *http.Response) bool {
	if resp.ContentLength >= 0 && len(resp.TransferEncoding) == 0 {
		return false
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	// Deno emits chunked finite bodies for Response.json. Buffer that finite
	// media type without per-chunk flushes, while preserving incremental
	// delivery for binary/unknown streams and SSE/NDJSON.
	if strings.HasPrefix(contentType, "application/json") {
		return false
	}
	return true
}

const workerRetirementObservationWindow = 500 * time.Millisecond

func isWorkerTransportReset(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "connection reset by peer") ||
		strings.Contains(message, "broken pipe") ||
		strings.Contains(message, "use of closed network connection")
}

// A worker can close its private listener before cmd.Wait publishes its
// retired exit state. Observe that short publication window only for a peer
// reset; replaying while the worker is still alive could duplicate a request
// after user code already performed side effects.
func (m *Manager) retiredAfterTransportReset(w *Worker, err error) bool {
	if w == nil || w.Kind != "user" || !isWorkerTransportReset(err) {
		return false
	}
	if m.retiredWorkerRetryable(w) {
		return true
	}
	if w.done == nil {
		return false
	}
	timer := time.NewTimer(workerRetirementObservationWindow)
	defer timer.Stop()
	select {
	case <-w.done:
		return m.retiredWorkerRetryable(w)
	case <-timer.C:
		return m.retiredWorkerRetryable(w)
	}
}

// noteWorkerTransportReset records a peer reset on the host→worker hop with
// enough connection and worker state to tell a stale pooled connection from a
// worker that closed a live one.
func (m *Manager) noteWorkerTransportReset(w *Worker, req *http.Request, err error, started time.Time) {
	m.workerTransportResets.Add(1)
	attrs := []any{
		"worker", w.ID, "service", w.Service, "kind", w.Kind,
		"worker_age_ms", started.Sub(w.started).Milliseconds(), "active", w.active.Load(),
		"retired", w.retired.Load(), "stopping", w.stopping.Load(),
		"method", req.Method, "content_length", req.ContentLength,
		"elapsed_ms", time.Since(started).Milliseconds(), "error", err.Error(),
	}
	slog.Warn("worker transport reset", append(attrs, engineConnDiagnostics(err, started)...)...)
}

func (m *Manager) proxyError(out http.ResponseWriter, w *Worker, err error) {
	name := "WorkerRequestCancelled"
	status := http.StatusBadGateway
	var short *framedBodyShortError
	if errors.As(err, &short) {
		// The main worker sent less than it declared; native rejects that
		// forward as an invalid worker response, not a retryable reset.
		name = "InvalidWorkerResponse"
		status = http.StatusInternalServerError
		err = short
	} else if m.retiredWorkerRetryable(w) || m.retiredAfterTransportReset(w, err) {
		// The request was admitted before an idle/process retirement became
		// visible. Preserve the native retryable admission signal so the main
		// worker can replay its bounded body prefix instead of exposing a
		// transport-level reset failure.
		name = "WorkerAlreadyRetired"
		status = http.StatusServiceUnavailable
		err = errors.New("request cannot be handled because the worker has already retired")
	} else if failure := w.runtimeFailure(); failure != "" && w.runtimeBooted() && !w.stopping.Load() {
		name = "InvalidWorkerResponse"
		status = http.StatusInternalServerError
		err = errors.New(failure)
	} else if w.Kind == "user" && w.stopping.Load() {
		err = errors.New("request has been cancelled by supervisor")
	} else if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
		name = "WorkerRequestIdleTimeout"
		status = http.StatusGatewayTimeout
	}
	if w.Kind == "main" && name == "WorkerRequestIdleTimeout" {
		out.WriteHeader(status)
		return
	}
	apiError(out, status, name, err)
}
