package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEventQueueRetainsBacklogAndDrainsBeforeEOF(t *testing.T) {
	q := newEventQueue()
	for i := 0; i < 10000; i++ {
		q.push(map[string]any{"index": i})
	}
	q.close()
	q.close()
	q.push(map[string]any{"index": -1})
	for i := 0; i < 10000; i++ {
		event, ok := q.pop(context.Background())
		if !ok || event["index"] != i {
			t.Fatalf("event %d: %#v %v", i, event, ok)
		}
	}
	if _, ok := q.pop(context.Background()); ok {
		t.Fatal("event stream did not end")
	}
}

func TestEventQueueConcurrentProducerConsumer(t *testing.T) {
	q := newEventQueue()
	go func() {
		for i := 0; i < 10000; i++ {
			q.push(map[string]any{"index": i})
		}
		q.close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := 0; i < 10000; i++ {
		event, ok := q.pop(ctx)
		if !ok || event["index"] != i {
			t.Fatalf("concurrent event %d: %#v %v", i, event, ok)
		}
	}
	if _, ok := q.pop(ctx); ok {
		t.Fatal("stream did not end")
	}
}

func TestShutdownCancelsWorkerStartupAndRemovesState(t *testing.T) {
	m, root := fixtureManager(t, `await new Promise(r=>setTimeout(r,10000));Deno.serve(()=>new Response("late"));`, 2)
	result := make(chan error, 1)
	go func() { _, err := m.Create(context.Background(), WorkerOptions{ServicePath: root}); result <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		started := len(m.workers) > 0
		m.mu.Unlock()
		if started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker process did not start")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.Close(ctx)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("startup completed during shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("startup was not cancelled")
	}
	if _, err := os.Stat(m.stateDir); !os.IsNotExist(err) {
		t.Fatalf("state remains after close: %v", err)
	}
}

func TestUnexpectedUserExitStillReportsUncaughtException(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{setTimeout(()=>{throw new Error("unexpected-user-failure")},5);return new Response("queued")});`, 2)
	m.Config.EventWorker = "capture-events-without-consumer"
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if r := invokeTest(t, m, w); r.Code != 200 {
		t.Fatalf("queued response: %d %s", r.Code, r.Body.String())
	}
	select {
	case <-w.done:
	case <-time.After(2 * time.Second):
		t.Fatal("unexpected failure did not exit worker")
	}
	m.events.close()
	var types []string
	for {
		event, ok := m.events.pop(context.Background())
		if !ok {
			break
		}
		if event["event_type"] != "Log" {
			types = append(types, event["event_type"].(string))
		}
	}
	if fmt.Sprint(types) != "[Boot UncaughtException]" {
		t.Fatalf("unexpected failure events: %v", types)
	}
}

func TestSupervisorShutdownDoesNotReportUncaughtException(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{while(true){Math.sqrt(Math.random())}});`, 2)
	m.Config.EventWorker = "capture-events-without-consumer"
	soft, hard := uint64(100), uint64(100)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, CPUTimeSoftLimitMs: &soft, CPUTimeHardLimitMs: &hard})
	if r := invokeTest(t, m, w); r.Code != 502 {
		t.Fatalf("CPU response: %d %s", r.Code, r.Body.String())
	} else {
		var body map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["name"] != "WorkerRequestCancelled" || body["message"] != "request has been cancelled by supervisor" {
			t.Fatalf("CPU error: %#v", body)
		}
	}
	<-w.done
	m.events.close()
	var types []string
	for {
		ev, ok := m.events.pop(context.Background())
		if !ok {
			break
		}
		types = append(types, ev["event_type"].(string))
	}
	if fmt.Sprint(types) != "[Boot Shutdown]" {
		t.Fatalf("CPU lifecycle: %v", types)
	}
}

func TestManagerDrainsDelayedEventsAndEndsIterator(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{EdgeRuntime.waitUntil((async()=>{await new Promise(r=>setTimeout(r,50));console.log("background-finished")})());return new Response("ok")});`, 2)
	eventRoot := t.TempDir()
	result := filepath.Join(eventRoot, "events.json")
	source := fmt.Sprintf(`const manager=new EventManager(), first=manager.nextEvent();
let concurrent;
try{await new EventManager().nextEvent()}catch(e){concurrent=e.name+":"+e.message}
const types=[],timestamps=[];
let next=await first;
while(!next.done){await new Promise(r=>setTimeout(r,100));types.push(next.value.event_type);timestamps.push(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(next.value.timestamp));next=await manager.nextEvent();}
await Deno.writeTextFile(%q,JSON.stringify({types,timestamps,concurrent,done:next.done}));`, result)
	if err := os.WriteFile(filepath.Join(eventRoot, "index.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	m.Config.EventWorker = eventRoot
	m.Config.MainService = root
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if r := invokeTest(t, m, w); r.Code != 200 {
		t.Fatalf("user response: %d %s", r.Code, r.Body.String())
	}
	m.Close(ctx)
	m.Close(ctx)
	data, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	const expected = `{"types":["Boot","Log","Shutdown"],"timestamps":[true,true,true],"concurrent":"Error:events worker receiver not available","done":true}`
	if string(data) != expected {
		t.Fatalf("drained events: %s", data)
	}
}
