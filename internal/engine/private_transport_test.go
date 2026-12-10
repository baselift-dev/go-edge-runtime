package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the actual private engine thread, including a cancelled host request
// and a response that requires a second shared buffer. The process must exit
// naturally when the final RPC releases its Worker reference.
func TestPrivateTransportCancellationAndLargeReplies(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required")
	}
	var cancelled, authorized atomic.Int32
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-go-edge-token") != "synthetic-test-token" || r.Header.Get("x-go-edge-worker") != "synthetic-worker" {
			http.Error(w, "missing test authorization", 401)
			return
		}
		io.Copy(io.Discard, r.Body)
		authorized.Add(1)
		if r.URL.Path == "/slow" {
			close(started)
			select {
			case <-r.Context().Done():
				cancelled.Add(1)
			case <-time.After(5 * time.Second):
			}
			return
		}
		if r.URL.Path == "/started" {
			<-started
		}
		json.NewEncoder(w).Encode(map[string]any{"data": strings.Repeat("x", 100000)})
	}))
	defer server.Close()
	directory := t.TempDir()
	for name, data := range map[string][]byte{"s3-worker.js": S3Worker, "s3-transport.js": S3Transport} {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	source := fmt.Sprintf(`import {createS3Transport} from "./s3-transport.js";
const transport=createS3Transport({controlURL:%q,token:"synthetic-test-token",id:"synthetic-worker"});
const getter=Object.getOwnPropertyDescriptor(Request.prototype,"signal");
const headers=Object.getOwnPropertyDescriptor(Request.prototype,"headers").get;
const has=Headers.prototype.has;
let exposed=false;
const events=[];const target=Object.getOwnPropertyDescriptor(Event.prototype,"target").get;
Object.defineProperty(Request.prototype,"signal",{...getter,get(){
 if(has.call(headers.call(this),"x-go-edge-token"))exposed=true;
 return getter.get.call(this);
}});
// A lazy private Worker must not pass through public EventTarget symbol setters.
for(const symbol of Object.getOwnPropertySymbols(new EventTarget())){
 Object.defineProperty(EventTarget.prototype,symbol,{configurable:true,set(value){
  if(Object.prototype.toString.call(this)==='[object Worker]')exposed=true;
  Object.defineProperty(this,symbol,{value,writable:true,configurable:true});
 }});
}
Object.defineProperty(MessageEvent.prototype,"data",{configurable:true,set(value){
 events.push(this);Object.defineProperty(this,"data",{value});
}});
const controller=new AbortController();
const slow=transport.request("/slow",{},controller.signal).then(()=>false,error=>error==="cancelled");
await transport.request("/started",{});
controller.abort("cancelled");
if(!await slow)throw new Error("cancellation reason lost");
for(const value of await Promise.all([transport.request("/large",{}),transport.request("/large",{})])){
 if(!value.ok||value.body.data!=="x".repeat(100000))throw new Error("large response corrupt");
}
if(transport.sync({op:"synthetic"}).data!=="x".repeat(100000))throw new Error("sync response corrupt");
for(const event of events)if(Object.prototype.toString.call(target.call(event))==="[object Worker]")exposed=true;
if(exposed)throw new Error("private request or message exposed");
console.log("ok");`, server.URL)
	path := filepath.Join(directory, "test.js")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, deno, "run", "--no-check", "--no-config", "--node-modules-dir=none", "--allow-net", "--allow-read="+directory, path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if cancelled.Load() != 1 || authorized.Load() != 5 {
		t.Fatalf("cancelled=%d authorized=%d", cancelled.Load(), authorized.Load())
	}
}
