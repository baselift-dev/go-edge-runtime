package runtime

import (
	"encoding/json"
	"net/url"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
)

type inspectorSession struct {
	target                                             *inspectorTarget
	client, upstream                                   *websocket.Conn
	done                                               chan struct{}
	closeOnce                                          sync.Once
	hostScripts                                        map[string]bool
	scripts                                            map[string]string
	watchBreak, ownsBreak, debuggerEnabled, hideResume bool
	breakpoint                                         string
	nextID                                             int64
	requests                                           map[int64]json.RawMessage
	internal                                           map[int64]string
}

func newInspectorSession(target *inspectorTarget, client, upstream *websocket.Conn, metadata map[string]any) *inspectorSession {
	target.mu.Lock()
	watch := target.mode == "inspect-brk" && !target.breakComplete
	target.mu.Unlock()
	s := &inspectorSession{target: target, client: client, upstream: upstream, done: make(chan struct{}), watchBreak: watch, hostScripts: map[string]bool{}, scripts: map[string]string{}, requests: map[int64]json.RawMessage{}, internal: map[int64]string{}}
	main, _ := metadata["url"].(string)
	base, _ := url.Parse(main)
	if base != nil {
		for _, name := range target.engineFiles {
			s.hostScripts[base.ResolveReference(&url.URL{Path: name}).String()] = true
		}
	}
	return s
}

func (s *inspectorSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.client.Close()
		s.upstream.Close()
		s.target.mu.Lock()
		if s.target.breakOwner == s {
			s.target.breakOwner = nil
		}
		s.target.mu.Unlock()
	})
}

type inspectorPacket struct {
	client bool
	kind   int
	data   []byte
	err    error
}

func (s *inspectorSession) run() {
	packets := make(chan inspectorPacket, 32)
	var readers sync.WaitGroup
	for _, source := range []struct {
		connection *websocket.Conn
		client     bool
	}{{s.client, true}, {s.upstream, false}} {
		readers.Add(1)
		go func(connection *websocket.Conn, client bool) {
			defer readers.Done()
			for {
				kind, data, err := connection.ReadMessage()
				select {
				case packets <- inspectorPacket{client, kind, data, err}:
				case <-s.done:
					return
				}
				if err != nil {
					return
				}
			}
		}(source.connection, source.client)
	}
	defer func() { s.close(); readers.Wait() }()
	for {
		select {
		case <-s.done:
			return
		case packet := <-packets:
			if packet.err != nil {
				return
			}
			var envelope map[string]json.RawMessage
			if packet.kind != websocket.TextMessage || json.Unmarshal(packet.data, &envelope) != nil || envelope == nil {
				destination := s.client
				if packet.client {
					destination = s.upstream
				}
				if destination.WriteMessage(packet.kind, packet.data) != nil {
					return
				}
				continue
			}
			if packet.client {
				if !s.fromClient(envelope) {
					return
				}
			} else if !s.fromEngine(envelope) {
				return
			}
		}
	}
}

func (s *inspectorSession) sendInternal(method string, params any) bool {
	s.nextID++
	s.internal[s.nextID] = method
	return s.upstream.WriteJSON(map[string]any{"id": s.nextID, "method": method, "params": params}) == nil
}

func (s *inspectorSession) fromClient(message map[string]json.RawMessage) bool {
	var method string
	json.Unmarshal(message["method"], &method)
	if method == "Debugger.enable" {
		s.debuggerEnabled = true
	}
	if method == "Debugger.disable" {
		s.debuggerEnabled = false
	}
	if method == "Runtime.runIfWaitingForDebugger" && s.watchBreak && !s.ownsBreak {
		s.target.mu.Lock()
		if !s.target.breakComplete && s.target.breakOwner == nil {
			s.target.breakOwner = s
			s.ownsBreak = true
		}
		s.target.mu.Unlock()
		if s.ownsBreak {
			if !s.debuggerEnabled && !s.sendInternal("Debugger.enable", map[string]any{}) {
				return false
			}
			// Instrumentation stops before execution of the first application
			// dependency as well as the entry module. A breakpoint on only the
			// entry URL would execute imported user code before the native pause.
			if !s.sendInternal("Debugger.setInstrumentationBreakpoint", map[string]string{"instrumentation": "beforeScriptExecution"}) {
				return false
			}
		}
	}
	if original, ok := message["id"]; ok {
		s.nextID++
		s.requests[s.nextID] = original
		message["id"], _ = json.Marshal(s.nextID)
	}
	return s.upstream.WriteJSON(message) == nil
}

func (s *inspectorSession) fromEngine(message map[string]json.RawMessage) bool {
	if raw, ok := message["id"]; ok {
		var id int64
		if json.Unmarshal(raw, &id) == nil {
			if internal, ok := s.internal[id]; ok {
				delete(s.internal, id)
				if len(message["error"]) != 0 {
					return false
				}
				if internal == "Debugger.setInstrumentationBreakpoint" {
					var result struct {
						BreakpointID string `json:"breakpointId"`
					}
					json.Unmarshal(message["result"], &result)
					s.breakpoint = result.BreakpointID
				}
				return true
			}
			if original, ok := s.requests[id]; ok {
				message["id"] = original
				delete(s.requests, id)
			}
		}
		return s.client.WriteJSON(message) == nil
	}
	var method string
	json.Unmarshal(message["method"], &method)
	if method == "Debugger.scriptParsed" {
		var params struct {
			ScriptID string `json:"scriptId"`
			URL      string `json:"url"`
		}
		json.Unmarshal(message["params"], &params)
		s.scripts[params.ScriptID] = params.URL
	}
	if method == "Debugger.resumed" && s.hideResume {
		s.hideResume = false
		return true
	}
	if method == "Debugger.paused" && s.watchBreak {
		var params map[string]json.RawMessage
		if json.Unmarshal(message["params"], &params) != nil {
			return false
		}
		var frames []struct {
			Location struct {
				ScriptID string `json:"scriptId"`
			} `json:"location"`
		}
		if json.Unmarshal(params["callFrames"], &frames) != nil || len(frames) == 0 {
			return false
		}
		script := s.scripts[frames[0].Location.ScriptID]
		if script == "" || strings.HasPrefix(script, "ext:") || strings.HasPrefix(script, "node:") || s.hostScripts[script] {
			s.hideResume = true
			if s.ownsBreak {
				return s.sendInternal("Debugger.resume", map[string]any{})
			}
			return true
		}
		s.watchBreak = false
		s.target.mu.Lock()
		s.target.breakComplete = true
		s.target.mu.Unlock()
		if s.ownsBreak && s.breakpoint != "" {
			if !s.sendInternal("Debugger.removeBreakpoint", map[string]string{"breakpointId": s.breakpoint}) {
				return false
			}
		}
		// This is the user's requested break-on-start, after the private
		// bootstrap has installed the runtime and before user code executes.
		params["reason"] = json.RawMessage(`"debugCommand"`)
		var hits []string
		json.Unmarshal(params["hitBreakpoints"], &hits)
		visible := make([]string, 0, len(hits))
		for _, hit := range hits {
			if hit != s.breakpoint {
				visible = append(visible, hit)
			}
		}
		params["hitBreakpoints"], _ = json.Marshal(visible)
		message["params"], _ = json.Marshal(params)
	}
	return s.client.WriteJSON(message) == nil
}
