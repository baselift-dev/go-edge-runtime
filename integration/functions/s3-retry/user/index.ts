Deno.serve(async()=>{
 try{return new Response(await Deno.readTextFile('/s3/bucket/key'))}
 catch(error){return Response.json({name:error.name,message:error.message},{status:500})}
});
