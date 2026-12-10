const mode=Deno.env.get('MODE');
if(mode==='zero-soft-boot'){while(true){}}
if(mode==='boot-cpu'){const end=performance.now()+1200;while(performance.now()<end){}}
Deno.serve(async()=>{
 if(mode==='private-capabilities')return Response.json({background:typeof globalThis.__go_edge_set_background,control:typeof globalThis.__go_edge_set_resource_handler,descriptor:Deno.env.get('GO_EDGE_ENGINE_RESOURCE_FD')??null});
 if(mode==='async-throw'){setTimeout(()=>{const end=performance.now()+80;while(performance.now()<end){};throw new Error('resource-async-failure')},20);return new Response('queued');}
 if(mode==='idle')await new Promise(resolve=>setTimeout(resolve,500));
 if(mode==='allocate'){
  try{new Uint8Array(65*1024*1024);return Response.json({error:null});}
  catch(error){return Response.json({error:error.name});}
 }
 if(mode==='crypto'){
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode('resource-probe'),'PBKDF2',false,['deriveBits']);
  const value=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new Uint8Array([1,2,3,4]),iterations:1000000,hash:'SHA-256'},key,256);
  return new Response(Array.from(new Uint8Array(value),n=>n.toString(16).padStart(2,'0')).join(''));
 }
 if(mode==='cpu'){while(true){}}
 if(mode==='heap'){const values=[];while(true){for(let n=0;n<100000;n++)values.push({n,text:String(values.length)});}}
 return new Response('ok');
});
