package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileFetchUsesSnapshotsAndDeniesSource(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{
 const denied=async(url,method="GET")=>{try{const r=await fetch(url,{method});await r.body?.cancel();return "allowed"}catch(e){return e.name+":"+e.message}};
 const asset=new URL("asset.txt#fragment",import.meta.url), source=import.meta.url;
 const r=await fetch(asset);const clone=r.clone();let immutable;try{r.headers.set("x-probe","1")}catch(e){immutable=e.name}
 const info={status:r.status,statusText:r.statusText,type:r.type,url:r.url===asset.href.split("#")[0],cloneURL:clone.url===r.url,headers:[...r.headers],immutable,text:await r.text(),clone:await clone.text()};
 await Deno.writeTextFile("/tmp/fetch.txt","temporary");info.tmp=await (await fetch("file:///tmp/fetch.txt")).text();
 info.source=await denied(source);info.missing=await denied("file:///tmp/missing");info.head=await denied(asset,"HEAD");
 const before=new AbortController();before.abort("before");try{await fetch(asset,{signal:before.signal})}catch(e){info.before=e}
 const after=new AbortController();const aborted=await fetch(asset,{signal:after.signal});after.abort("after");try{await aborted.text()}catch(e){info.after=e}
 return Response.json(info);
});`, 2)
	root = fileFetchSourceRoot(t, root)
	asset := filepath.Join(root, "asset.txt")
	if err := os.WriteFile(asset, []byte("snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, StaticPatterns: []string{asset}})
	if err := os.WriteFile(asset, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	want := `{"status":200,"statusText":"OK","type":"basic","url":true,"cloneURL":true,"headers":[],"immutable":"TypeError","text":"snapshot","clone":"snapshot","tmp":"temporary","source":"TypeError:NetworkError when attempting to fetch resource","missing":"TypeError:NetworkError when attempting to fetch resource","head":"TypeError:Fetching files only supports the GET method: received HEAD","before":"before","after":"after"}`
	if r := invokeTest(t, m, w); r.Code != 200 || r.Body.String() != want {
		t.Fatalf("file fetch: %d %s", r.Code, r.Body.String())
	}
}

func TestFileFetchBoundarySurvivesPublicBuiltinChanges(t *testing.T) {
	m, root := fixtureManager(t, `import {posix} from "node:path";
const source=import.meta.url, physical=new URL(source).pathname;
const requestURL=Object.getOwnPropertyDescriptor(Request.prototype,"url"), NativeRequest=Request;
Object.defineProperty(Object.prototype,physical,{value:physical,configurable:true});
posix.resolve=()=>physical; String.prototype.startsWith=()=>false;
Object.defineProperty(Request.prototype,"url",{...requestURL,get:()=>"https://example.invalid/"});
globalThis.Request=function(){return new NativeRequest(source)};
Deno.serve(async()=>{let sourceBlocked=false,directBlocked=false;try{await fetch(source)}catch(e){sourceBlocked=e.name==="TypeError"}try{await Deno.readTextFile(physical)}catch(e){directBlocked=e.name==="NotFound"}return Response.json({sourceBlocked,directBlocked});});`, 2)
	root = fileFetchSourceRoot(t, root)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	if r := invokeTest(t, m, w); r.Code != 200 || r.Body.String() != `{"sourceBlocked":true,"directBlocked":true}` {
		t.Fatalf("file fetch boundary: %d %s", r.Code, r.Body.String())
	}
}

// /tmp is the native virtual mount. Use an ordinary source directory so an
// absolute file URL addresses the service rather than the virtual /tmp tree.
func fileFetchSourceRoot(t *testing.T, original string) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", "file-fetch-test-")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	data, err := os.ReadFile(filepath.Join(original, "index.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "index.ts"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}
