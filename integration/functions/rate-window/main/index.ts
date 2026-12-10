Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);if(mode==='health')return new Response('ready');
 const ttl=mode==='long'?9223372037:mode==='zero'?0:mode==='expiry'?1:60;
 try{
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',forceCreate:true,memoryLimitMb:128,workerTimeoutMs:20000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,envVars:[['RATE_WINDOW_TEST_URL',Deno.env.get('RATE_WINDOW_TEST_URL')]],traceRateLimitOptions:{key:'window-'+mode,rules:[{matches:'.*',ttl,budget:{global:1,local:1}}]}});
 return await worker.fetch(request);
 }catch(error){return Response.json({name:error.name,message:error.message},{status:500})}
});
