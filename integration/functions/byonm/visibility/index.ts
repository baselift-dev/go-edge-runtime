import value from 'local-pkg';
Deno.serve(async()=>{
 const out={value};
 for(const [key,path] of Object.entries({source:'./index.ts',package:'./node_modules/local-pkg/package.json',directory:'./node_modules/local-pkg',host:'/etc/hostname'})){
 try { if(key==='directory')out[key]=Array.fromAsync?await Array.fromAsync(Deno.readDir(new URL(path,import.meta.url)),e=>e.name):[];else out[key]=(await Deno.readTextFile(new URL(path,import.meta.url))).includes(key==='source'?'const out':key==='package'?'local-pkg':'impossible');}catch(e){out[key]=e.name;}
 }
 return Response.json(out);
});
