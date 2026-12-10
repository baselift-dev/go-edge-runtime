Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);if(mode==='health')return new Response('ready');
 try{const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',forceCreate:true,memoryLimitMb:128,workerTimeoutMs:6000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,envVars:[['MODE',mode]]});return await worker.fetch(request)}
 catch(error){return Response.json({name:error.name,message:error.message},{status:500})}
});
