package runtime

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newReachableTestServer keeps the waitUntil side-effect tests independent of
// the worker's private loopback namespace. User workers deliberately reject
// loopback targets because the Go control listener shares that namespace; a
// non-loopback address exercises the same HTTP side effect without weakening
// that production boundary.
func newReachableTestServer(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	host := ""
	for _, address := range mustInterfaceAddrs(t) {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() {
			host = ip.String()
			break
		}
	}
	if host == "" {
		t.Skip("no non-loopback IPv4 address available for worker side-effect test")
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	port := listener.Addr().(*net.TCPAddr).Port
	return server, fmt.Sprintf("http://%s:%d", host, port)
}

func mustInterfaceAddrs(t *testing.T) []net.Addr {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	return addresses
}

func TestWaitUntilDoesNotObserveThenablesOrSpecies(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{
  let reads=0,calls=0,same=true;
  const pending=new Promise(resolve=>setTimeout(resolve,100));
  Object.defineProperty(pending,"constructor",{get(){reads++;throw new Error("constructor accessed")}});
  const subclass=new(class extends Promise{static get [Symbol.species](){reads++;throw new Error("species accessed")}})(resolve=>setTimeout(resolve,100));
  const values=[undefined,null,42,{}, {get then(){reads++;return resolve=>{calls++;resolve()}}},
   {get then(){reads++;throw new Error("then accessed")}}, pending,subclass];
  for(const value of values)same=EdgeRuntime.waitUntil(value)===value&&same;
  await Promise.resolve();await Promise.resolve();
  return Response.json({same,reads,calls});
 });`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if response := invokeTest(t, m, worker); response.Code != 200 || response.Body.String() != `{"same":true,"reads":0,"calls":0}` {
		t.Fatalf("unexpected argument observation: %d %s", response.Code, response.Body.String())
	}
	time.Sleep(150 * time.Millisecond)
	if count := m.Cleanup(time.Second); count != 1 {
		t.Fatalf("settled promises retained: %d", count)
	}
}

func TestWaitUntilDoesNotRetainSettledDuplicateOrProxyPromises(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{
  const resolved=Promise.resolve();EdgeRuntime.waitUntil(resolved);
  const rejected=Promise.reject(new Error("handled"));rejected.catch(()=>{});EdgeRuntime.waitUntil(rejected);
  EdgeRuntime.waitUntil(new Proxy(resolved,{}));
  const pending=new Promise(resolve=>setTimeout(resolve,80));EdgeRuntime.waitUntil(pending);EdgeRuntime.waitUntil(pending);
  return new Response("ok");
 });`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if response := invokeTest(t, m, worker); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	time.Sleep(120 * time.Millisecond)
	if count := m.Cleanup(time.Second); count != 1 {
		t.Fatalf("retention bug: %d", count)
	}
}

func TestWaitUntilLeavesUnhandledRejectionFatal(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(()=>{
  EdgeRuntime.waitUntil(new Promise((_,reject)=>setTimeout(()=>reject(new Error("unhandled background")),30)));
  return new Response("ok");
 });`, 1)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if response := invokeTest(t, m, worker); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	select {
	case <-worker.done:
	case <-time.After(2 * time.Second):
		t.Fatal("waitUntil silently handled an unhandled rejection")
	}
}

func TestWaitUntilDrainPreservesSpeciesAndCannotBeReinitialized(t *testing.T) {
	completed := make(chan struct{}, 1)
	server, serverURL := newReachableTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { completed <- struct{}{}; w.WriteHeader(204) }))
	defer server.Close()
	m, root := fixtureManager(t, "", 1)
	relative, err := filepath.Rel(root, m.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	source := fmt.Sprintf(`Deno.serve(async()=>{
  const base=new URL(%q,import.meta.url).href;
  const {initializeBackgroundTasks}=await import(base+"/background.js");
  let sealed=false;try{initializeBackgroundTasks(true)}catch(e){sealed=e instanceof TypeError}
  const pending=new Promise(resolve=>setTimeout(async()=>{await fetch(%q,{method:"POST"});resolve()},180));
  Object.defineProperty(pending,"constructor",{get(){throw new Error("drain accessed constructor")}});
  EdgeRuntime.waitUntil(pending);
  return new Response(String(sealed));
 });`, filepath.ToSlash(relative), serverURL)
	if err := os.WriteFile(filepath.Join(root, "index.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if response := invokeTest(t, m, worker); response.Code != 200 || response.Body.String() != "true" {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m.Close(ctx)
	select {
	case <-completed:
	default:
		t.Fatal("shutdown did not await the background side effect")
	}
}

func TestSoftRetirementPreservesBackgroundAndHardDeadline(t *testing.T) {
	for _, mode := range []string{"completes", "pending", "blocked-engine", "blocked-beforeunload"} {
		t.Run(mode, func(t *testing.T) {
			completed := make(chan struct{}, 1)
			server, serverURL := newReachableTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				completed <- struct{}{}
				w.WriteHeader(204)
			}))
			defer server.Close()
			background := fmt.Sprintf(`new Promise(resolve=>setTimeout(async()=>{await fetch(%q);resolve()},800))`, serverURL)
			if mode == "pending" || mode == "blocked-engine" {
				background = `new Promise(()=>{})`
			}
			block := ""
			if mode == "blocked-engine" {
				block = `setTimeout(()=>{while(true){}},450);`
			}
			if mode == "blocked-beforeunload" {
				block = `addEventListener("beforeunload",event=>{if(event.detail.reason==="early_drop")while(true){}});`
			}
			m, root := fixtureManager(t, `Deno.serve(()=>{EdgeRuntime.waitUntil(`+background+`);`+block+`return new Response("started")});`, 1)
			m.Config.GracefulExit = 4 * time.Second
			wall, cpu := uint64(1200), uint64(0)
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &wall, CPUTimeSoftLimitMs: &cpu, CPUTimeHardLimitMs: &cpu})
			if response := invokeTest(t, m, worker); response.Code != 200 {
				t.Fatal(response.Body.String())
			}
			if mode == "completes" {
				deadline := time.Now().Add(time.Second)
				for !worker.retired.Load() && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if !worker.retired.Load() || worker.stopping.Load() {
					t.Fatal("soft retirement entered shutdown before pending work completed")
				}
				select {
				case <-completed:
				case <-time.After(time.Second):
					t.Fatal("background side effect was lost")
				}
			}
			select {
			case <-worker.done:
			case <-time.After(2 * time.Second):
				t.Fatal("pending work or a blocked idle query escaped the hard wall budget")
			}
			worker.mu.Lock()
			reason := worker.shutdownEvent["reason"]
			exitError := worker.err
			worker.mu.Unlock()
			expected := "WallClockTime"
			if mode == "completes" {
				expected = "EarlyDrop"
			}
			if reason != expected {
				t.Fatalf("shutdown reason = %v, want %s", reason, expected)
			}
			if mode == "completes" && exitError != nil {
				t.Fatalf("early drop failed instead of exiting normally: %v", exitError)
			}
		})
	}
}
