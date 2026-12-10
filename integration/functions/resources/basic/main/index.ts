Deno.serve(async request => {
 const mode = new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('resource-ready');
 try {
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/resource/user',forceCreate:true,memoryLimitMb:64,workerTimeoutMs:mode==='zero-soft-boot'?1000:8000,cpuTimeSoftLimitMs:['heap','allocate','zero-soft-boot'].includes(mode)?0:150,cpuTimeHardLimitMs:['heap','allocate'].includes(mode)?0:150,envVars:[['MODE',mode]]});
 return await worker.fetch(request);
 }catch(error){return Response.json({error:error.name,message:error.message},{status:500});}
});
