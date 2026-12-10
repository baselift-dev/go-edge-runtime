package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

type inspectorTarget struct {
	registered                           chan struct{}
	id, kind, mode, entry, relativeEntry string
	engineFiles                          []string
	mu                                   sync.Mutex
	address                              string
	bootstrapURL                         string
	protocolV5                           bool
	protocolRejected                     bool
	waitReady                            bool
	controlEOF                           bool
	controlFailure                       string
	controlDone                          chan struct{}
	controlOnce                          sync.Once
	registerOnce                         sync.Once
	breakComplete                        bool
	breakOwner                           *inspectorSession
}

func (t *inspectorTarget) waitsForSession() bool {
	return t.kind == "user" && (t.mode == "inspect-wait" || t.mode == "inspect-brk")
}

func inspectorCLIFlag(mode string) (string, error) {
	switch mode {
	case "inspect", "inspect-brk", "inspect-wait":
		return "--" + mode + "=127.0.0.1:0", nil
	default:
		return "", errors.New("invalid inspector mode")
	}
}

func (t *inspectorTarget) registerLocked() {
	if t.address == "" || t.kind == "user" && (t.bootstrapURL == "" || !t.protocolV5 || t.protocolRejected || !t.controlEOF) || t.waitsForSession() && !t.waitReady {
		return
	}
	t.registerOnce.Do(func() {
		if t.registered != nil {
			close(t.registered)
		}
	})
}

const inspectorControlLimit = 4096

// User startup messages come only from a dedicated Unix socketpair inherited by
// the patched engine. Application stdout and stderr never enter this parser.
// Main-worker inspection continues to parse the patched CLI's standard stderr.
func (t *inspectorTarget) startup(line string) bool {
	var address string
	if t.kind == "user" {
		if strings.HasPrefix(line, "GO_EDGE_INSPECTOR_MAIN ") {
			module := strings.TrimPrefix(line, "GO_EDGE_INSPECTOR_MAIN ")
			u, err := url.Parse(module)
			if err != nil || u.Scheme != "file" || u.Host != "" || !strings.HasSuffix(u.Path, "/bootstrap.js") {
				return false
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.address != "" || t.bootstrapURL != "" || t.protocolV5 || t.protocolRejected {
				return false
			}
			t.bootstrapURL = module
			t.registerLocked()
			return true
		}
		if strings.HasPrefix(line, "GO_EDGE_INSPECTOR_PROTOCOL ") {
			protocol := strings.TrimPrefix(line, "GO_EDGE_INSPECTOR_PROTOCOL ")
			t.mu.Lock()
			defer t.mu.Unlock()
			// The patched v5 engine emits this synchronously between MAIN and
			// ADDR, before it constructs or runs the application worker. Rejecting
			// an address received first makes a relabelled v2 archive terminally
			// unable to register even if application code later prints a marker.
			if t.address != "" {
				return false
			}
			if t.protocolRejected || t.bootstrapURL == "" || t.protocolV5 || protocol != "v5 "+t.mode {
				t.protocolRejected = true
				return false
			}
			t.protocolV5 = true
			return true
		}
		if strings.HasPrefix(line, "GO_EDGE_INSPECTOR_WAIT_READY ") {
			mode := strings.TrimPrefix(line, "GO_EDGE_INSPECTOR_WAIT_READY ")
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.waitReady {
				return false
			}
			if t.protocolRejected || !t.protocolV5 || t.bootstrapURL == "" || t.address == "" || !t.waitsForSession() || mode != t.mode {
				t.protocolRejected = true
				return false
			}
			t.waitReady = true
			t.registerLocked()
			return true
		}
		if !strings.HasPrefix(line, "GO_EDGE_INSPECTOR_ADDR ") {
			return false
		}
		address = strings.TrimPrefix(line, "GO_EDGE_INSPECTOR_ADDR ")
	} else {
		if !strings.HasPrefix(line, "Debugger listening on ws://") {
			return false
		}
		u, err := url.Parse(strings.TrimPrefix(line, "Debugger listening on "))
		if err != nil {
			return false
		}
		address = u.Host
	}
	parsed, err := netip.ParseAddrPort(address)
	if err != nil || !parsed.Addr().IsLoopback() || parsed.Port() == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.address != "" {
		return false
	}
	if t.kind == "user" && (t.bootstrapURL == "" || !t.protocolV5 || t.protocolRejected) {
		t.protocolRejected = true
		return false
	}
	t.address = parsed.String()
	t.registerLocked()
	return true
}

func (t *inspectorTarget) finishControl(failure string) {
	t.mu.Lock()
	complete := t.address != "" && t.bootstrapURL != "" && t.protocolV5 && !t.protocolRejected && (!t.waitsForSession() || t.waitReady)
	if failure != "" || !complete {
		t.protocolRejected = true
		if failure == "" {
			failure = "incomplete inspector control transcript"
		}
		t.controlFailure = failure
	} else {
		t.controlEOF = true
		t.registerLocked()
	}
	t.mu.Unlock()
	t.controlOnce.Do(func() {
		if t.controlDone != nil {
			close(t.controlDone)
		}
	})
}

// readControl accepts only newline-terminated UTF-8 records and commits the
// target only after a complete transcript followed by EOF. Returning on the
// first error lets the caller close the read end, so a faulty engine cannot
// retain a blocked reader or append data after the terminal record.
func (t *inspectorTarget) readControl(input io.Reader) {
	t.readControlVerified(input, nil)
}

func (t *inspectorTarget) readControlVerified(input io.Reader, verify func() error) {
	reader := bufio.NewReaderSize(input, inspectorControlLimit)
	total := 0
	for {
		line, err := reader.ReadSlice('\n')
		total += len(line)
		if total > inspectorControlLimit {
			t.finishControl("inspector control transcript exceeds limit")
			return
		}
		if errors.Is(err, bufio.ErrBufferFull) || len(line) > inspectorControlLimit {
			t.finishControl("inspector control record exceeds limit")
			return
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				if verify != nil {
					if verifyErr := verify(); verifyErr != nil {
						t.finishControl("verify inspector worker identity: " + verifyErr.Error())
						return
					}
				}
				t.finishControl("")
			} else if errors.Is(err, io.EOF) {
				t.finishControl("partial inspector control record at EOF")
			} else {
				t.finishControl("read inspector control: " + err.Error())
			}
			return
		}
		line = line[:len(line)-1]
		if !utf8.Valid(line) {
			t.finishControl("inspector control record is not UTF-8")
			return
		}
		if !t.startup(string(line)) {
			t.finishControl("invalid inspector control transcript")
			return
		}
	}
}

func (t *inspectorTarget) controlError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.controlFailure == "" {
		return nil
	}
	return errors.New(t.controlFailure)
}

func (t *inspectorTarget) writeBootstrapAfterControl(output io.WriteCloser, input []byte) error {
	defer output.Close()
	select {
	case <-t.registered:
		_, err := io.Copy(output, bytes.NewReader(input))
		return err
	case <-t.controlDone:
		// Successful EOF commits registered before it closes controlDone.
		select {
		case <-t.registered:
			_, err := io.Copy(output, bytes.NewReader(input))
			return err
		default:
			return t.controlError()
		}
	}
}

type inspectorServer struct {
	manager  *Manager
	server   *http.Server
	client   *http.Client
	v8       string
	mu       sync.Mutex
	closed   bool
	sessions map[*inspectorSession]struct{}
	wg       sync.WaitGroup
}

func newInspectorServer(m *Manager, listener net.Listener) *inspectorServer {
	s := &inspectorServer{manager: m, client: &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}, sessions: map[*inspectorSession]struct{}{}}
	ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
	defer cancel()
	if data, err := exec.CommandContext(ctx, m.Config.Deno, "--version").Output(); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "v8 ") {
				s.v8 = strings.TrimPrefix(line, "v8 ")
			}
		}
	}
	s.server = &http.Server{Addr: listener.Addr().String(), Handler: s, ReadHeaderTimeout: 10 * time.Second}
	go s.server.Serve(listener)
	return s
}

func (s *inspectorServer) Close() {
	s.mu.Lock()
	s.closed = true
	var sessions []*inspectorSession
	for session := range s.sessions {
		sessions = append(sessions, session)
	}
	s.mu.Unlock()
	s.server.Close()
	for _, session := range sessions {
		session.close()
	}
	s.wg.Wait()
	s.client.CloseIdleConnections()
}

func (s *inspectorServer) targets() []*inspectorTarget {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	var targets []*inspectorTarget
	for _, worker := range s.manager.workers {
		if worker.inspector != nil {
			targets = append(targets, worker.inspector)
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	return targets
}

func (s *inspectorServer) metadata(ctx context.Context, target *inspectorTarget) (map[string]any, error) {
	target.mu.Lock()
	address := target.address
	bootstrapURL := target.bootstrapURL
	protocolV5 := target.protocolV5
	protocolRejected := target.protocolRejected
	waitReady := target.waitReady
	controlEOF := target.controlEOF
	target.mu.Unlock()
	if address == "" || target.kind == "user" && (!protocolV5 || protocolRejected || !controlEOF) || target.waitsForSession() && !waitReady {
		return nil, errors.New("inspector has not registered")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+address+"/json/list", nil)
	if err != nil {
		return nil, err
	}
	response, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var list []map[string]any
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&list); err != nil {
		return nil, err
	}
	for _, metadata := range list {
		module, _ := metadata["url"].(string)
		if module == bootstrapURL {
			return metadata, nil
		}
	}
	return nil, errors.New("inspector target has not registered")
}

func (t *inspectorTarget) sourceURL(metadata map[string]any) string {
	if t.relativeEntry == "" {
		return t.entry
	}
	main, _ := metadata["url"].(string)
	base, err := url.Parse(main)
	if err != nil {
		return t.entry
	}
	entry, err := url.Parse(t.relativeEntry)
	if err != nil {
		return t.entry
	}
	return base.ResolveReference(entry).String()
}

func inspectorError(out http.ResponseWriter, status int, message string) {
	out.WriteHeader(status)
	io.WriteString(out, message)
}

func inspectorUUID(raw string) (string, bool) {
	if len(raw) == 45 && strings.HasPrefix(raw, "urn:uuid:") {
		raw = raw[9:]
	} else if len(raw) == 38 && raw[0] == '{' && raw[37] == '}' {
		raw = raw[1:37]
	}
	if len(raw) == 36 {
		if raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
			return "", false
		}
		raw = raw[:8] + raw[9:13] + raw[14:18] + raw[19:23] + raw[24:]
	}
	if len(raw) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return "", false
	}
	raw = strings.ToLower(raw)
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:], true
}

func (s *inspectorServer) ServeHTTP(out http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		inspectorError(out, 404, "Not Found")
		return
	}
	switch request.URL.Path {
	case "/json/version":
		jsonResponse(out, 200, map[string]string{"Browser": "go-edge-runtime-inspector", "Protocol-Version": "1.3", "V8-Version": s.v8})
		return
	case "/json", "/json/list":
		list := make([]map[string]any, 0)
		for _, target := range s.targets() {
			metadata, err := s.metadata(request.Context(), target)
			if err != nil {
				continue
			}
			metadata["id"] = target.id
			metadata["url"] = target.sourceURL(metadata)
			metadata["description"] = "Go Edge Runtime"
			metadata["title"] = "Go Edge Runtime - " + target.kind
			metadata["webSocketDebuggerUrl"] = "ws://" + request.Host + "/ws/" + target.id
			metadata["devtoolsFrontendUrl"] = "devtools://devtools/bundled/js_app.html?ws=" + request.Host + "/ws/" + target.id + "&experiments=true&v8only=true"
			list = append(list, metadata)
		}
		jsonResponse(out, 200, list)
		return
	}
	if !strings.HasPrefix(request.URL.Path, "/ws/") {
		inspectorError(out, 404, "Not Found")
		return
	}
	id, valid := inspectorUUID(strings.TrimPrefix(request.URL.Path, "/ws/"))
	if !valid {
		inspectorError(out, 400, "Malformed inspector UUID")
		return
	}
	var target *inspectorTarget
	for _, candidate := range s.targets() {
		if candidate.id == id {
			target = candidate
			break
		}
	}
	if target == nil {
		inspectorError(out, 404, "Invalid inspector UUID")
		return
	}
	if !websocket.IsWebSocketUpgrade(request) || request.Header.Get("Sec-WebSocket-Version") != "13" || request.Header.Get("Sec-WebSocket-Key") == "" {
		inspectorError(out, 400, "Not a valid Websocket Request")
		return
	}
	metadata, err := s.metadata(request.Context(), target)
	if err != nil {
		inspectorError(out, 404, "Invalid inspector UUID")
		return
	}
	address, _ := metadata["webSocketDebuggerUrl"].(string)
	u, err := url.Parse(address)
	target.mu.Lock()
	privateAddress := target.address
	target.mu.Unlock()
	if err != nil || u.Scheme != "ws" || u.Host != privateAddress {
		inspectorError(out, 502, "Invalid engine inspector address")
		return
	}
	dialer := websocket.Dialer{Proxy: nil, HandshakeTimeout: 2 * time.Second}
	upstream, _, err := dialer.DialContext(request.Context(), address, nil)
	if err != nil {
		inspectorError(out, 502, "Engine inspector unavailable")
		return
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	client, err := upgrader.Upgrade(out, request, nil)
	if err != nil {
		upstream.Close()
		return
	}
	session := newInspectorSession(target, client, upstream, metadata)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		session.close()
		return
	}
	s.sessions[session] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	defer func() {
		session.close()
		s.mu.Lock()
		delete(s.sessions, session)
		s.mu.Unlock()
		s.wg.Done()
	}()
	session.run()
}
