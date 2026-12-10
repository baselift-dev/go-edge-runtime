Deno.serve(async request => {
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('resource-ready');
 try{
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/resource/user',forceCreate:true,memoryLimitMb:64,workerTimeoutMs:5000,cpuTimeSoftLimitMs:mode==='later-alarm'?50:150,cpuTimeHardLimitMs:mode==='later-alarm'?250:150,envVars:[['MODE',mode]]});
 return await worker.fetch(request);
 }catch(error){return Response.json({error:error.name,message:error.message},{status:500});}
});
