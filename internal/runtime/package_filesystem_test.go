package runtime

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zhangjunzhao/go-edge-runtime/internal/eszip"
)

func TestNativeNPMPackageAssets(t *testing.T) {
	m, _ := fixtureManager(t, "", 2)
	b, err := os.ReadFile("../eszip/testdata/native-npm.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := eszip.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for i := range a.Modules {
		if a.Modules[i].Specifier == "npm/index.ts" {
			a.Modules[i].Source = []byte(`import ms from "npm:ms@2.1.3";
import fs from "node:fs/promises";
const asset=new URL("package.json",import.meta.resolve("npm:ms@2.1.3"));
const initialized=JSON.parse(Deno.readTextFileSync(asset)).name;
const initialStat=Deno.statSync(asset);
Deno.serve(async()=>{const info=await Deno.stat(asset);const names=[];for await(const e of Deno.readDir(new URL(".",asset)))names.push(e.name);return Response.json({initialized,initialFile:initialStat.isFile,name:JSON.parse(await fs.readFile(asset,"utf8")).name,mode:info.mode,mtime:info.mtime,size:info.size,names});});`)
			a.Modules[i].SourceMap = nil
		}
	}
	b, err = a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{MaybeEszip: b})
	want := `{"initialized":"ms","initialFile":true,"name":"ms","mode":0,"mtime":null,"size":732,"names":["index.js","license.md","package.json","readme.md"]}`
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != want {
		t.Fatalf("package assets: %d %s", got.Code, got.Body.String())
	}
}

func TestPackageFilesystemRejectsEscapingSymlink(t *testing.T) {
	m, root := fixtureManager(t, `const root=Deno.env.get("ROOT");
String.prototype.startsWith=()=>true;
Deno.serve(async()=>{const read=async(p)=>{try{return await Deno.readTextFile(p)}catch{return "denied"}};return Response.json({allowed:await read(root+"/node_modules/probe/data.txt"),escaped:await read(root+"/node_modules/probe/escape.txt")});});`, 2)
	pkg := filepath.Join(root, "node_modules", "probe")
	if err := os.MkdirAll(pkg, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{filepath.Join(pkg, "package.json"): `{"name":"probe","version":"1.0.0"}`, filepath.Join(pkg, "data.txt"): "package-data", filepath.Join(root, "outside.txt"): "outside-package"} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "outside.txt"), filepath.Join(pkg, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ROOT", root}}})
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != `{"allowed":"package-data","escaped":"denied"}` {
		t.Fatalf("package boundary: %d %s", got.Code, got.Body.String())
	}
}

func TestPackageFileHandlesStayReadOnlyAndCloseStreams(t *testing.T) {
	m, root := fixtureManager(t, `import fs from "node:fs/promises";
const asset=Deno.env.get("ROOT")+"/node_modules/probe/data.txt";
Deno.serve(async()=>{
 const f=await Deno.open(asset,{write:true,create:true,truncate:true});
 const b=new Uint8Array(3); await f.read(b); const first=new TextDecoder().decode(b);
 await f.seek(-3,2); f.readSync(b); const tail=new TextDecoder().decode(b);
 const eof=await f.read(b); const errors=[];
 for(const name of ["write","writeSync","stat","statSync","sync","syncSync","truncate","lock","unlock","utime"]){try{await f[name](b)}catch(e){errors.push(e.name)}}
 f.close();let closed;try{await f.read(b)}catch(e){closed=e.name}
 const stream=await Deno.open(asset);const text=await new Response(stream.readable).text();
 let streamClosed;try{stream.close()}catch(e){streamClosed=e.name}
 const byob=await Deno.open(asset);const reader=byob.readable.getReader({mode:"byob"});let byobText="";for(;;){const r=await reader.read(new Uint8Array(4));if(r.done)break;byobText+=new TextDecoder().decode(r.value)}
 const cancel=await Deno.open(asset);await cancel.readable.cancel();cancel[Symbol.dispose]();
 const dispose=await Deno.open(asset);dispose[Symbol.dispose]();dispose[Symbol.dispose]();
 const h=await fs.open(asset,"r");let nodeStat;try{await h.stat()}catch(e){nodeStat=e.name}await h.close();
 return Response.json({first,tail,eof,errors,closed,text,streamClosed,byobText,nodeStat,unchanged:await Deno.readTextFile(asset)});
});`, 2)
	pkg := filepath.Join(root, "node_modules", "probe")
	if err := os.MkdirAll(pkg, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"package.json": `{"name":"probe","version":"1.0.0"}`, "data.txt": "abcdefghi"} {
		if err := os.WriteFile(filepath.Join(pkg, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ROOT", root}}})
	want := `{"first":"abc","tail":"ghi","eof":null,"errors":["NotSupported","NotSupported","NotSupported","NotSupported","NotSupported","NotSupported","NotSupported","NotSupported","NotSupported","NotSupported"],"closed":"BadResource","text":"abcdefghi","streamClosed":"BadResource","byobText":"abcdefghi","nodeStat":"NotSupported","unchanged":"abcdefghi"}`
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != want {
		t.Fatalf("package file handles: %d %s", got.Code, got.Body.String())
	}
}
