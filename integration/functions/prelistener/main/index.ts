Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('ready');
 const options={servicePath:'/app/probe/user',envVars:[['MODE',mode]],cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,workerTimeoutMs:3000,memoryLimitMb:64};
 try{
  const worker=await EdgeRuntime.userWorkers.create(options);
  await new Promise(r=>setTimeout(r,100));
  const count=await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(500);
  return Response.json({created:true,count});
 }catch(error){return Response.json({name:error.name,message:error.message},{status:500});}
});
