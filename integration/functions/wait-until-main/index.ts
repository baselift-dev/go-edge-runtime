Deno.serve(async request=>{
 const url=new URL(request.url);
 if(url.pathname==='/health') return new Response('wait-until-ready');
 if(url.pathname==='/cleanup') return Response.json({count:await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(100)});
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/functions/wait-until-user',workerTimeoutMs:0,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0});
 return await worker.fetch(request);
});
