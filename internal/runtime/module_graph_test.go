package runtime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompiledModuleGraphIsImmutable(t *testing.T) {
	var changed atomic.Bool
	var unexpected atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		if r.URL.Path != "/declared.js" {
			unexpected.Add(1)
		}
		fmt.Fprintf(w, "export default %t", changed.Load())
	}))
	defer source.Close()
	code := `const missing=new URL("unlisted.json",import.meta.url).href;
Deno.serve(async()=>{
 const listed=await import("./listed.json",{with:{type:"json"}});
 const variable=await import(new URL("listed.json",import.meta.url).href,{with:{type:"json"}});
 const remote=await import("` + source.URL + `/declared.js");
 const deny=async(url,type)=>{try{await import(url,type?{with:{type}}:{});return "allowed"}catch(e){return e.name}};
 await Deno.writeTextFile("/tmp/code.json",'{"value":42}');
 const temp="file://"+await Deno.realPath("/tmp/code.json");
 const blob=URL.createObjectURL(new Blob(["export default 42"],{type:"application/javascript"}));
 const data="data:text/javascript,"+encodeURIComponent("export default 42");
 const result={listed:listed.default.value,variable:variable.default.value,remote:remote.default,unlisted:await deny(missing,"json"),temp:await deny(temp,"json"),blob:await deny(blob),unknownRemote:await deny("` + source.URL + `"+"/unlisted.js"),data:(await import(data)).default};
 URL.revokeObjectURL(blob);return Response.json(result);
});`
	m, root := fixtureManager(t, code, 2)
	for name, data := range map[string]string{"listed.json": `{"value":"before"}`, "unlisted.json": `{"value":"outside"}`} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	changed.Store(true)
	if err := os.WriteFile(filepath.Join(root, "listed.json"), []byte(`{"value":"after"}`), 0600); err != nil {
		t.Fatal(err)
	}
	want := `{"listed":"before","variable":"before","remote":false,"unlisted":"TypeError","temp":"TypeError","blob":"TypeError","unknownRemote":"TypeError","data":42}`
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != want {
		t.Fatalf("immutable graph: %d %s", got.Code, got.Body.String())
	}
	if got := unexpected.Load(); got != 0 {
		t.Fatalf("unlisted network module was fetched %d times", got)
	}
}

func TestModulePreparationDoesNotConsumeWorkerLifetime(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `export default "ready"`)
	}))
	defer source.Close()
	m, root := fixtureManager(t, `import value from "`+source.URL+`/slow.js";Deno.serve(()=>new Response(value));`, 2)
	wall := uint64(400)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, WorkerTimeoutMs: &wall})
	time.Sleep(50 * time.Millisecond) // Run at least two supervisor ticks.
	if w.retired.Load() {
		t.Fatal("compilation consumed the running worker's lifetime")
	}
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != "ready" {
		t.Fatalf("first request after preparation: %d %s", got.Code, got.Body.String())
	}
}
