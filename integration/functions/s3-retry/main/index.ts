Deno.serve(async request=>{
 if(new URL(request.url).pathname==='/health')return new Response('ready');
 const backoff=new URL(request.url).pathname==='/zero'?0:9223372037;
 try{
  const w=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',envVars:[],memoryLimitMb:128,workerTimeoutMs:2000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,s3FsConfig:{endpointUrl:Deno.env.get('S3_RETRY_TEST_URL'),region:'us-east-1',forcePathStyle:true,credentials:{accessKeyId:'synthetic-key',secretAccessKey:'synthetic-secret'},retryConfig:{mode:'standard',maxAttempts:3,initialBackoffSec:backoff,maxBackoffSec:backoff,useStaticExponentialBase:true}}});
  return await w.fetch(request);
 }catch(error){return Response.json({name:error.name,message:error.message},{status:500})}
});
