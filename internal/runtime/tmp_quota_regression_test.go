package runtime

import "testing"

func TestTemporaryStreamsAndCopiesRetainQuota(t *testing.T) {
	for _, mode := range []string{"stream", "pipe", "copy", "directory"} {
		t.Run(mode, func(t *testing.T) {
			m, root := fixtureManager(t, `import fs from "node:fs/promises";
const mode=Deno.env.get("QUOTA_TEST_MODE");
Deno.serve(async()=>{
 const quota=mode==="directory"?32:16;
 const result={};
 if(mode==="stream"||mode==="pipe"){
  const file=await Deno.open("/tmp/file",{create:true,write:true});
  const stream=file.writable;
  if(stream!==file.writable||stream!==Object.getOwnPropertyDescriptor(Object.getPrototypeOf(file),"writable").get.call(file))throw new Error("stream identity changed");
  file.write=async()=>{throw new Error("public write must not intercept private quota writes")};
  let limited=false;
  if(mode==="pipe"){
   const input=new ReadableStream({start(c){c.enqueue(new Uint8Array(8));c.enqueue(new Uint8Array(9));c.close()}});
   try{await input.pipeTo(stream)}catch(e){limited=e.message.includes("filesystem quota exceeded")}
  }else{
   const writer=stream.getWriter();writer.closed.catch(()=>{});
   await writer.write(new Uint8Array(8));
   try{await writer.write(new Uint8Array(9))}catch(e){limited=e.message.includes("filesystem quota exceeded")}
   await writer.abort();
  }
  result.limited=limited;result.size=(await Deno.stat("/tmp/file")).size;
  await Deno.remove("/tmp/file");
 }else{
  const directory=mode==="directory",size=directory?16:8;
  if(directory){await Deno.mkdir("/tmp/source");await Deno.writeFile("/tmp/source/a",new Uint8Array(8));await Deno.writeFile("/tmp/source/b",new Uint8Array(8));}
  else await Deno.writeFile("/tmp/source",new Uint8Array(size));
  const results=await Promise.all(["/tmp/a","/tmp/b"].map(async dest=>{
   try{if(directory)await fs.cp("/tmp/source",dest,{recursive:true});else await Deno.copyFile("/tmp/source",dest);return true}
   catch(e){if(!e.message.includes("filesystem quota exceeded"))throw e;return false}
  }));
  result.limited=results.filter(Boolean).length===1;result.size=size;
  await Deno.remove("/tmp/source",{recursive:directory});
  await Deno.remove(results[0]?"/tmp/a":"/tmp/b",{recursive:directory});
 }
 await Deno.writeFile("/tmp/recovery",new Uint8Array(quota));
 result.recovered=(await Deno.stat("/tmp/recovery")).size;
 return Response.json(result);
});`, 2)
			quota := float64(16)
			expected := `{"limited":true,"size":8,"recovered":16}`
			if mode == "directory" {
				quota = 32
				expected = `{"limited":true,"size":16,"recovered":32}`
			}
			worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: TmpFSConfig{"quota": quota}, EnvVars: [][2]string{{"QUOTA_TEST_MODE", mode}}})
			response := invokeTest(t, m, worker)
			if response.Code != 200 || response.Body.String() != expected {
				t.Fatalf("%d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestTemporaryQuotaUsesActualBufferLength(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{
  const outcomes=[];
  for(const mode of ["file","handle","stream","stream-subarray","text"]){
   const data=new Uint8Array(17);Object.defineProperty(data,"byteLength",{get(){return 0}});
   let file,writer;
   try{
    if(mode==="file")await Deno.writeFile("/tmp/file",data);
    else if(mode==="text"){
     const encode=TextEncoder.prototype.encode;TextEncoder.prototype.encode=()=>new Uint8Array();
     try{await Deno.writeTextFile("/tmp/file","x".repeat(17))}finally{TextEncoder.prototype.encode=encode}
    }else{
     file=await Deno.open("/tmp/file",{create:true,write:true});
     if(mode.startsWith("stream")){
      writer=file.writable.getWriter();writer.closed.catch(()=>{});
      if(mode==="stream-subarray"){
       const subarray=Uint8Array.prototype.subarray;
       Uint8Array.prototype.subarray=()=>new Uint8Array();
       try{await writer.write(data)}finally{Uint8Array.prototype.subarray=subarray}
      }else await writer.write(data);
     }else await file.write(data);
    }
    outcomes.push(false);
   }catch(e){outcomes.push(e.message.includes("filesystem quota exceeded"))}
   finally{try{if(writer)await writer.abort();else file?.close()}catch{}}
   try{if((await Deno.stat("/tmp/file")).size!==0)throw new Error("quota overflow persisted");await Deno.remove("/tmp/file")}catch(e){if(e.name!=="NotFound")throw e}
  }
  return Response.json(outcomes);
 });`, 2)
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: TmpFSConfig{"quota": float64(16)}})
	response := invokeTest(t, m, worker)
	if response.Code != 200 || response.Body.String() != `[true,true,true,true,true]` {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
}
