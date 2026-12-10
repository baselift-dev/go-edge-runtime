Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);if(mode==='health')return new Response('ready');
 try{
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',forceCreate:true,memoryLimitMb:128,workerTimeoutMs:15000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,tmpFsConfig:{quota:mode==='cp-directory'?8192:16},envVars:[['MODE',mode]]});
 return await worker.fetch(request);
 }catch(e){return Response.json({name:e.name,message:e.message},{status:500})}
});
