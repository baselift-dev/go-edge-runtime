Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('ready');
 if(mode==='slow'){await new Promise(r=>setTimeout(r,500));return new Response('ready');}
 const budget=mode==='rate'?1:100;
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',forceCreate:true,memoryLimitMb:128,workerTimeoutMs:20000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,traceRateLimitOptions:{key:'private-transport-'+mode,rules:[{matches:'.*',ttl:60,budget:{global:budget,local:budget}}]}});
 return await worker.fetch(request);
});
