import fs from 'node:fs';
const mode=Deno.env.get('MODE');
const accepted=async fn=>{try{await fn();return true}catch(e){if(e.message.includes('filesystem quota exceeded'))return false;throw e}};
const result={};
if(mode==='copy-sync'||mode==='cp-sync'){
 Deno.writeFileSync('/tmp/source',new Uint8Array(8));
 const checked=fn=>{try{fn();return true}catch(e){if(e.message.includes('filesystem quota exceeded'))return false;throw e}};
 const copy=dest=>mode==='copy-sync'?Deno.copyFileSync('/tmp/source',dest):fs.cpSync('/tmp/source',dest);
 result.copies=[checked(()=>copy('/tmp/one')),checked(()=>copy('/tmp/two'))].filter(Boolean).length;
 result.total=8*(1+result.copies);
 result.extra=checked(()=>Deno.writeFileSync('/tmp/extra',new Uint8Array(1)));
}else if(mode==='stream'||mode==='stream-prototype'||mode==='handle'){
 const file=await Deno.open('/tmp/file',{create:true,write:true});
 const stream=mode==='stream-prototype'?Object.getOwnPropertyDescriptor(Object.getPrototypeOf(file),'writable').get.call(file):mode==='stream'?file.writable:null;
 const writer=stream?.getWriter();
 await(writer?writer.write(new Uint8Array(8)):file.write(new Uint8Array(8)));
 result.limited=!await accepted(()=>writer?writer.write(new Uint8Array(9)):file.write(new Uint8Array(9)));
 if(writer)await writer.abort();else file.close();
 result.size=(await Deno.stat('/tmp/file')).size;
 await Deno.remove('/tmp/file');await Deno.writeFile('/tmp/recovered',new Uint8Array(16));
 result.recovered=(await Deno.stat('/tmp/recovered')).size;
}else if(mode==='copy-failed'){
 await Deno.writeFile('/tmp/source',new Uint8Array(8));
 let failed=false;try{await Deno.copyFile('/tmp/source','/tmp/missing/file')}catch{failed=true}
 result.failed=failed;result.recovered=await accepted(()=>Deno.writeFile('/tmp/next',new Uint8Array(8)));
 result.total=(await Deno.stat('/tmp/source')).size+(await Deno.stat('/tmp/next')).size;
}else{
 const directory=mode==='cp-directory',size=directory?4096:8,source='/tmp/source';
 if(directory){await Deno.mkdir(source);await Deno.writeFile(source+'/a',new Uint8Array(2048));await Deno.writeFile(source+'/b',new Uint8Array(2048));}
 else await Deno.writeFile(source,new Uint8Array(size));
 const copy=dest=>mode==='copy-sync'?Deno.copyFileSync(source,dest):mode==='cp-sync'?fs.cpSync(source,dest):mode==='cp'||directory?fs.promises.cp(source,dest,{recursive:true}):Deno.copyFile(source,dest);
 const results=mode==='copy-concurrent'?await Promise.all(['/tmp/one','/tmp/two'].map(dest=>accepted(()=>copy(dest)))):[await accepted(()=>copy('/tmp/one')),await accepted(()=>copy('/tmp/two'))];
 result.copies=results.filter(Boolean).length;result.total=size*(1+result.copies);
 result.extra=await accepted(()=>Deno.writeFile('/tmp/extra',new Uint8Array(1)));
}
Deno.serve(()=>Response.json(result));
