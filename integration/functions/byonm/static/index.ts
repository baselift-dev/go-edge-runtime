import value from 'local-pkg';
Deno.serve(async()=>{
 let text,bytes;
 try{text=await Deno.readTextFile(new URL('./asset.txt',import.meta.url));}catch(e){text=e.name;}
 try{bytes=Array.from(await Deno.readFile(new URL('./asset.bin',import.meta.url)));}catch(e){bytes=e.name;}
 return Response.json({value,text,bytes});
});
