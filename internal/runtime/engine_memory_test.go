package runtime

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestConfiguredLowMemoryBeforeUnloadRatio(t *testing.T) {
	for _, ratio := range []uint64{0, 10} {
		t.Run(fmt.Sprint(ratio), func(t *testing.T) {
			m, root := fixtureManager(t, `let memory=false,retained;addEventListener("beforeunload",e=>{if(e.detail.reason==="memory")memory=true});Deno.serve(async()=>{retained=new Uint8Array(32*1024*1024);retained.fill(1);await new Promise(r=>setTimeout(r,300));return Response.json({memory,size:retained.length})});`, 1)
			m.Config.BeforeUnloadMemoryPct = &ratio
			limit, disabled := uint64(150), uint64(0)
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, MemoryLimitMb: &limit, WorkerTimeoutMs: &disabled, CPUTimeSoftLimitMs: &disabled, CPUTimeHardLimitMs: &disabled})
			response := invokeTest(t, m, worker)
			if expected := fmt.Sprintf(`{"memory":%t,"size":33554432}`, ratio != 0); response.Code != 200 || response.Body.String() != expected {
				t.Fatalf("memory alert: %d %s, want %s", response.Code, response.Body.String(), expected)
			}
		})
	}
}

func TestMemoryQueryUsesUserIsolateAcrossServingStyles(t *testing.T) {
	for name, source := range map[string]string{
		"serve":  `const data=new Uint8Array(32*1024*1024);data.fill(1);Deno.serve(()=>new Response(String(data.length)));`,
		"node":   `import http from "node:http";const data=new Uint8Array(32*1024*1024);data.fill(1);http.createServer((req,res)=>res.end(String(data.length))).listen(9000);`,
		"legacy": `const data=new Uint8Array(32*1024*1024);data.fill(1);for await(const conn of Deno.listen({port:9000})){(async()=>{for await(const event of Deno.serveHttp(conn))await event.respondWith(new Response(String(data.length)))})()}`,
	} {
		t.Run(name, func(t *testing.T) {
			m, root := fixtureManager(t, source, 1)
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
			if response := invokeTest(t, m, worker); response.Code != 200 || response.Body.String() != "33554432" {
				t.Fatalf("%d %s", response.Code, response.Body.String())
			}
			memory := m.sampleEngineMemory(context.Background(), worker)
			if !memory.valid || memory.used < 32<<20 || memory.used > 96<<20 {
				t.Fatalf("invalid user isolate sample: %+v", memory)
			}
		})
	}
}

// Oversized individual ArrayBuffers now reject immediately with RangeError,
// as proved by the native oracle. Use growing reachable heap objects to verify
// host termination of a V8 allocation violation while JavaScript is blocked.
func TestMemoryLimitStillTerminatesBlockedHeapAllocation(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{setTimeout(()=>{const values=[];while(true){for(let n=0;n<100000;n++)values.push({n,text:String(values.length)})}},30);return new Response("started")});`, 1)
	memory, disabled := uint64(64), uint64(0)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, MemoryLimitMb: &memory, WorkerTimeoutMs: &disabled, CPUTimeSoftLimitMs: &disabled, CPUTimeHardLimitMs: &disabled})
	if response := invokeTest(t, m, worker); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	select {
	case <-worker.done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked heap allocation bypassed memory supervision")
	}
	worker.mu.Lock()
	reason := worker.shutdownEvent["reason"]
	worker.mu.Unlock()
	if reason != "Memory" {
		t.Fatalf("shutdown: %v", reason)
	}
}
