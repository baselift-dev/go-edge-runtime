package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestS3ReadFileHandlesStaleSizeHintsAndBufferViews(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required")
	}
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "s3-filesystem.js"), S3FileSystem, 0600); err != nil {
		t.Fatal(err)
	}
	source := `import {Buffer} from "node:buffer";
import {installS3FileSystem} from "./s3-filesystem.js";
let hint=0,payload=new Uint8Array(),offset=0,closed=0,fail=false,direct=false;
function call(r){
 if(r.op==="readFile"){
  if(direct)return payload.slice();
  const error=new Error("one-shot response limit");error.code="EFBIG";throw error;
 }
 if(r.op==="openReadFile"){offset=0;return {handle:1,size:hint}}
 if(r.op==="open"){offset=0;return 1}
 if(r.op==="close"){closed++;return null}
 if(r.op==="read"){
  if(fail)throw new TypeError("synthetic read failure");
  if(offset===payload.length)return null;
  const end=Math.min(offset+r.size,payload.length),part=payload.subarray(offset,end);offset=end;
  return Buffer.from(part).toString("base64");
 }
 throw new Error("unexpected operation "+r.op);
}
installS3FileSystem({virtualFile:methods=>methods},{sync:call,call:async r=>call(r)});
const assert=(value,message)=>{if(!value)throw new Error(message)};
for(const sync of [false,true]){
 for(const [expected,hinted] of [[0,0],[17,17],[2097165,2097165],[2097165,17],[17,2097165]]){
  payload=Uint8Array.from({length:expected},(_,i)=>i%251);hint=hinted;const before=closed;
  const data=sync?Deno.readFileSync("/s3/file"):await Deno.readFile("/s3/file");
  assert(data.constructor===Uint8Array,"public result must be Uint8Array");
  assert(data.length===payload.length&&data.every((b,i)=>b===payload[i]),"stale size corrupted content");
  assert(closed===before+1,"handle leaked");
 }
 for(const invalid of [false,true]){
  const before=closed;hint=invalid?-1:17;fail=!invalid;
  let error;try{if(sync)Deno.readFileSync("/s3/file");else await Deno.readFile("/s3/file")}catch(e){error=e}
  assert(error instanceof (invalid?RangeError:TypeError),"allocation/read error lost");
  assert(closed===before+1,"failure leaked handle");fail=false;
 }
 payload=Uint8Array.from({length:16},(_,i)=>i+1);
 const f=await Deno.open("/s3/file");
 const output=new Uint8Array(40).fill(99),view=output.subarray(7,23);
 const n=sync?f.readSync(view):await f.read(view);f.close();
 assert(n===16&&output.every((b,i)=>i>=7&&i<23?b===i-6:b===99),"read overwrote buffer view boundaries");
}
direct=true;payload=Uint8Array.from({length:31},(_,i)=>255-i);
for(const sync of [false,true]){
 const data=sync?Deno.readFileSync("/s3/file"):await Deno.readFile("/s3/file");
 assert(data.constructor===Uint8Array&&data.length===payload.length&&data.every((b,i)=>b===payload[i]),"direct readFile RPC corrupted content");
}
console.log("ok");`
	path := filepath.Join(directory, "test.js")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, deno, "run", "--no-check", "--no-config", "--node-modules-dir=none", path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}
