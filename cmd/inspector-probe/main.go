// Inspector-probe exercises real CDP sessions against either Docker runtime.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type client struct {
	connection *websocket.Conn
	next       int
	scripts    map[string]string
	pauses     []map[string]any
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func connect(url string) *client {
	connection, _, err := websocket.DefaultDialer.Dial(url, nil)
	check(err)
	return &client{connection: connection, next: 40, scripts: map[string]string{}}
}
func (c *client) read() map[string]any {
	check(c.connection.SetReadDeadline(time.Now().Add(8 * time.Second)))
	var message map[string]any
	check(c.connection.ReadJSON(&message))
	switch message["method"] {
	case "Debugger.scriptParsed":
		p := message["params"].(map[string]any)
		c.scripts[p["scriptId"].(string)] = p["url"].(string)
	case "Debugger.paused":
		c.pauses = append(c.pauses, message["params"].(map[string]any))
	}
	return message
}
func (c *client) call(method string, params any) map[string]any {
	defer func() {
		if err := recover(); err != nil {
			panic(fmt.Sprintf("%s: %v", method, err))
		}
	}()
	c.next += 7
	id := c.next
	if params == nil {
		params = map[string]any{}
	}
	check(c.connection.WriteJSON(map[string]any{"id": id, "method": method, "params": params}))
	for {
		message := c.read()
		if message["id"] != float64(id) {
			continue
		}
		if message["error"] != nil {
			panic(fmt.Sprintf("%s: %+v", method, message))
		}
		return message["result"].(map[string]any)
	}
}
func (c *client) pause() map[string]any {
	for len(c.pauses) == 0 {
		c.read()
	}
	p := c.pauses[0]
	c.pauses = c.pauses[1:]
	frame := p["callFrames"].([]any)[0].(map[string]any)
	location := frame["location"].(map[string]any)
	p["sourceURL"] = c.scripts[location["scriptId"].(string)]
	p["lineNumber"], p["columnNumber"] = location["lineNumber"], location["columnNumber"]
	return p
}

func run(url, mode, fetch, initialSuffix, initialSourceContains string) map[string]any {
	c := connect(url)
	defer c.connection.Close()
	c.call("Runtime.enable", nil)
	c.call("Debugger.enable", nil)
	c.call("Runtime.runIfWaitingForDebugger", nil)
	result := map[string]any{}
	if mode == "inspect-brk" {
		p := c.pause()
		if !strings.HasSuffix(p["sourceURL"].(string), initialSuffix) || p["reason"] != "debugCommand" {
			panic(fmt.Sprintf("initial pause: %+v", p))
		}
		result["initialPause"] = map[string]any{"url": p["sourceURL"], "reason": p["reason"], "line": p["lineNumber"], "column": p["columnNumber"]}
		value := c.call("Runtime.evaluate", map[string]any{"expression": "typeof EdgeRuntime.waitUntil", "returnByValue": true})
		if value["result"].(map[string]any)["value"] != "function" {
			panic("initial pause precedes runtime initialization")
		}
		frame := p["callFrames"].([]any)[0].(map[string]any)
		source := c.call("Debugger.getScriptSource", map[string]any{"scriptId": frame["location"].(map[string]any)["scriptId"]})
		if initialSourceContains != "" && !strings.Contains(source["scriptSource"].(string), initialSourceContains) {
			panic("dependency source unavailable")
		}
		c.call("Debugger.resume", nil)
	}
	if fetch != "" {
		bp := c.call("Debugger.setBreakpointByUrl", map[string]any{"urlRegex": "/inspector-user/index.ts$", "lineNumber": 2})
		response := make(chan string, 1)
		go func() {
			client := http.Client{Timeout: 8 * time.Second}
			r, err := client.Get(fetch)
			if err != nil {
				response <- err.Error()
				return
			}
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil {
				response <- err.Error()
				return
			}
			response <- string(body)
		}()
		p := c.pause()
		if !strings.HasSuffix(p["sourceURL"].(string), "/inspector-user/index.ts") {
			panic(fmt.Sprintf("handler pause: %+v", p))
		}
		frame := p["callFrames"].([]any)[0].(map[string]any)
		value := c.call("Debugger.evaluateOnCallFrame", map[string]any{"callFrameId": frame["callFrameId"], "expression": "value", "returnByValue": true})
		if value["result"].(map[string]any)["value"] != "inspector-value" {
			panic("handler lexical scope unavailable")
		}
		result["handlerBreakpoint"] = true
		c.call("Debugger.removeBreakpoint", map[string]any{"breakpointId": bp["breakpointId"]})
		c.call("Debugger.resume", nil)
		result["response"] = <-response
		if result["response"] != "inspector-value:response" {
			panic(fmt.Sprintf("fetch: %+v", result["response"]))
		}
	}
	c.connection.Close()
	reconnected := connect(url)
	defer reconnected.connection.Close()
	reconnected.call("Runtime.enable", nil)
	value := reconnected.call("Runtime.evaluate", map[string]any{"expression": "1+2", "returnByValue": true})
	if value["result"].(map[string]any)["value"] != float64(3) {
		panic("reconnect evaluate failed")
	}
	result["reconnected"] = true
	return result
}

func main() {
	url := flag.String("url", "", "Inspector WebSocket URL")
	mode := flag.String("mode", "inspect", "Inspection mode")
	fetch := flag.String("fetch", "", "Invoke handler and stop on its source breakpoint")
	initialSuffix := flag.String("initial-suffix", "/inspector-user/dependency.ts", "Required inspect-brk source URL suffix")
	initialSourceContains := flag.String("initial-source-contains", "inspector-value", "Required text in the initial paused source; empty disables this check")
	wake := flag.String("wake-url", "", "Optional HTTP activity during main inspector diagnosis")
	flag.Parse()
	if *wake != "" {
		go func() {
			client := http.Client{Timeout: time.Second}
			for {
				if response, err := client.Get(*wake); err == nil {
					io.Copy(io.Discard, response.Body)
					response.Body.Close()
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}()
	check(json.NewEncoder(os.Stdout).Encode(run(*url, *mode, *fetch, *initialSuffix, *initialSourceContains)))
}
