package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStaticAssetsSnapshotAndSourceIsolation(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{let blocked=false;try{await Deno.readTextFile(new URL("index.ts",import.meta.url))}catch(e){blocked=e.name==="NotFound"}return Response.json({asset:await Deno.readTextFile("assets/data.txt"),blocked,cwd:Deno.cwd()})});`, 2)
	path := filepath.Join(root, "assets", "data.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, StaticPatterns: []string{filepath.Join(root, "**", "*.txt")}})
	if err := os.WriteFile(path, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	result := invokeTest(t, m, w)
	if result.Code != 200 || result.Body.String() != `{"asset":"before","blocked":true,"cwd":""}` {
		t.Fatalf("%d %s", result.Code, result.Body.String())
	}
}

func TestDenoAndNodeShareTmpAndQuota(t *testing.T) {
	m, root := fixtureManager(t, `import {writeFile,readFile,unlink} from "node:fs/promises";Deno.serve(async()=>{await writeFile("/tmp/a","12345678");let limited=false;try{await Deno.writeTextFile("/tmp/b","123456789")}catch(e){limited=e.message.includes("filesystem quota exceeded")}const shared=await Deno.readTextFile("/tmp/a");await unlink("/tmp/a");await Deno.writeTextFile("/tmp/c","replacement");const roundtrip=await readFile("/tmp/c","utf8");return Response.json({shared,limited,roundtrip})});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: map[string]any{"quota": float64(16)}})
	result := invokeTest(t, m, w)
	if result.Code != 200 || result.Body.String() != `{"shared":"12345678","limited":true,"roundtrip":"replacement"}` {
		t.Fatalf("%d %s", result.Code, result.Body.String())
	}
}

func TestTmpConfigurationAndCleanup(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{await Deno.writeTextFile("/tmp/a","x");return new Response(await Deno.realPath("/tmp/a"))});`, 2)
	base := t.TempDir()
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: map[string]any{"base": base, "prefix": "prefix-", "suffix": "-suffix", "randomLen": float64(12)}})
	result := invokeTest(t, m, w)
	path := strings.TrimSpace(result.Body.String())
	if result.Code != 200 || !strings.HasPrefix(path, filepath.Join(base, "prefix-")) || !strings.HasSuffix(path, "-suffix/a") {
		t.Fatalf("%d %s", result.Code, path)
	}
	if n := m.Cleanup(time.Second); n != 1 {
		t.Fatalf("cleanup acknowledgement: %d", n)
	}
	<-w.done
	// Process exit notification precedes asynchronous directory cleanup; Close
	// waits for the reaper and its filesystem cleanup.
	m.wg.Wait()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("temporary directory remains: %v", err)
	}
}

func TestNodeBuiltinRoutesAndDescriptorQuota(t *testing.T) {
	m, root := fixtureManager(t, `
import fs,{writeFile as callbackWrite,readFile as callbackRead} from "node:fs";
import {open,writeFile,unlink} from "node:fs/promises";
import {createRequire} from "node:module";
import {promisify} from "node:util";
import {Buffer} from "node:buffer";
const cjs=createRequire(import.meta.url)("fs");
Deno.serve(async()=>{
 await promisify(callbackWrite)("/tmp/a","12345678");
 const shared=await Deno.readTextFile("/tmp/a");
 const h=await open("/tmp/a",fs.constants.O_RDWR);
 let limited=false;try{await h.write(Buffer.alloc(9),0,9,0)}catch(e){limited=e.message.includes("filesystem quota exceeded")}
 await h.close();await unlink("/tmp/a");
 await promisify(cjs.writeFile)("/tmp/b","replacement");
 const roundtrip=await promisify(callbackRead)("/tmp/b","utf8");
 let syncBlocked=false,sourceBlocked=false;
 try{cjs.readFileSync("/tmp/b")}catch(e){syncBlocked=e.message==="Deno.readFileSync is blocklisted on the current context"}
 try{await cjs.promises.readFile("index.ts")}catch(e){sourceBlocked=e.name==="NotFound"&&e.code==="ENOENT"}
 return Response.json({shared,limited,roundtrip,syncBlocked,sourceBlocked});
});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: map[string]any{"quota": float64(16)}})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != `{"shared":"12345678","limited":true,"roundtrip":"replacement","syncBlocked":true,"sourceBlocked":true}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
}

func TestDenoFilesystemWatchersMatchNativeNamespace(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{
 const result={watchFs:typeof Deno.watchFs,FsWatcher:typeof Deno.FsWatcher};
 const fs=await import("node:fs");
 try{const watcher=fs.watch("/tmp",()=>{});watcher.close();result.nodeWatch="ok"}
 catch(e){result.nodeWatch=e.name}
 return Response.json(result);
});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != `{"watchFs":"undefined","FsWatcher":"undefined","nodeWatch":"ok"}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
}

func TestPermissionFacadeDoesNotGrantEngineCapabilities(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{const a=await Deno.permissions.query({name:"env"});const b=await Deno.permissions.request({name:"env"});const c=Deno.permissions.revokeSync({name:"env"});let denied=false;try{Deno.env.get("SECRET")}catch(e){denied=e.name==="NotCapable"}return Response.json({state:a.state,same:a===b&&a===c,denied})});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"SECRET", "hidden"}}, Permissions: map[string]any{"allow_env": []any{}, "deny_env": []any{"SECRET"}}})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != `{"state":"granted","same":true,"denied":true}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
}

func TestEngineFilesystemCapabilitiesAreNotExported(t *testing.T) {
	m, root := fixtureManager(t, `import fs from "node:fs/promises";
Deno.serve(async()=>{
 const original=Deno.env.get("ENGINE_MODULES");
 let originalDenied=false;try{await import(original+"/filesystem.js")}catch(e){originalDenied=e.name==="TypeError"}
 const base=new URL(Deno.env.get("ENGINE_MODULES_RELATIVE"),import.meta.url).href;
 const filesystem=await import(base+"/filesystem.js");
 const node=await import(base+"/node-fs.js");
 const packages=await import(base+"/package-filesystem.js");
 const fileFetch=await import(base+"/file-fetch.js");
 let resetBlocked=0;
 for(const fn of [()=>filesystem.installFileSystem({}),()=>node.installNodeFS({}),()=>packages.installPackageFileSystem({npmRoots:["/"]}),()=>fileFetch.createFileFetch(()=>{})]){try{fn()}catch(e){if(e.message.includes("already initialized"))resetBlocked++}}
 await fs.writeFile("/tmp/a","12345678");let limited=false;
 try{await fs.writeFile("/tmp/b","123456789")}catch(e){limited=e.message.includes("filesystem quota exceeded")}
 return Response.json({exportedCapabilities:typeof filesystem.getFileSystem,resetBlocked,limited,originalDenied});
});`, 2)
	relative, err := filepath.Rel(root, filepath.Dir(m.bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ENGINE_MODULES", fileURL(filepath.Dir(m.bootstrap))}, {"ENGINE_MODULES_RELATIVE", relative}}, TmpFSConfig: map[string]any{"quota": float64(16)}})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != `{"exportedCapabilities":"undefined","resetBlocked":4,"limited":true,"originalDenied":true}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
}

func TestPrivateS3InitializersAreSealed(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(map[bool]string{false: "without-S3", true: "with-S3"}[configured], func(t *testing.T) {
			m, root := fixtureManager(t, `Deno.serve(async()=>{
 const base=new URL(Deno.env.get("ENGINE_MODULES_RELATIVE"),import.meta.url).href;
 const transport=await import(base+"/s3-transport.js");
 const filesystem=await import(base+"/s3-filesystem.js");
 let sealed=0;
 try{transport.createS3Transport({s3:true})}catch(e){if(e.message.includes("already initialized"))sealed++}
 try{filesystem.installS3FileSystem({},null)}catch(e){if(e.message.includes("already initialized"))sealed++}
 return Response.json({sealed,worker:typeof Worker,shared:SharedArrayBuffer===ArrayBuffer});
});`, 2)
			relative, err := filepath.Rel(root, filepath.Dir(m.bootstrap))
			if err != nil {
				t.Fatal(err)
			}
			o := WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ENGINE_MODULES_RELATIVE", relative}}, Permissions: map[string]any{"allow_read": []any{filepath.Dir(m.bootstrap)}, "allow_env": []any{"ENGINE_MODULES_RELATIVE"}}}
			if configured {
				o.S3FSConfig = map[string]any{"endpointUrl": "http://127.0.0.1:1", "region": "us-east-1", "credentials": map[string]any{"accessKeyId": "test", "secretAccessKey": "test"}}
			}
			w := createTestWorker(t, m, o)
			r := invokeTest(t, m, w)
			if r.Code != 200 || r.Body.String() != `{"sealed":2,"worker":"undefined","shared":true}` {
				t.Fatalf("%d %s", r.Code, r.Body.String())
			}
		})
	}
}
