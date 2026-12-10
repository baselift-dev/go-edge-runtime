Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);if(mode==='health')return new Response('ready');
 let observations=0;
 const s3={endpointUrl:'http://s3:9000',region:'us-east-1',credentials:{accessKeyId:'synthetic-key',secretAccessKey:'synthetic-secret'}};
 switch(mode){
 case 'valid':break;
 case 'unknown':s3.unknown=true;break;
 case 'toJSON':s3.toJSON=()=>{observations++;return {endpointUrl:s3.endpointUrl,region:s3.region,credentials:s3.credentials}};break;
 case 'credentials-toJSON':s3.credentials.toJSON=()=>{observations++;return {accessKeyId:'synthetic-key',secretAccessKey:'synthetic-secret'}};break;
 case 'credentials-getter':Object.defineProperty(s3.credentials,'accessKeyId',{get(){observations++;return 'synthetic-key'}});break;
 case 'boxed':s3.region=new String('us-east-1');s3.credentials.accessKeyId=new String('synthetic-key');break;
 case 'missing-credentials':delete s3.credentials;break;
 case 'null-credentials':s3.credentials=null;break;
 case 'missing-secret':delete s3.credentials.secretAccessKey;break;
 case 'number-key':s3.credentials.accessKeyId=42;break;
 case 'expires-bigint':s3.credentials.expiresAfter=4000000000n;break;
 case 'expires-fraction':s3.credentials.expiresAfter=4000000000.5;break;
 case 'expires-negative':s3.credentials.expiresAfter=-1;break;
 case 'force-string':s3.forcePathStyle='true';break;
 case 'force-null':s3.forcePathStyle=null;break;
 case 'retry-empty':s3.retryConfig={};break;
 case 'retry-mode-object':s3.retryConfig={mode:{standard:123}};break;
 case 'retry-toJSON':s3.retryConfig={mode:'standard',toJSON(){observations++;return {mode:'standard'}}};break;
 case 'retry-max-bigint':s3.retryConfig={mode:'standard',maxAttempts:(1n<<32n)+3n};break;
 case 'retry-backoff-bigint':s3.retryConfig={mode:'standard',initialBackoffSec:1n,maxBackoffSec:20n};break;
 case 'retry-static-string':s3.retryConfig={mode:'standard',useStaticExponentialBase:'true'};break;
 case 'retry-unknown-mode':s3.retryConfig={mode:'unknown'};break;
 default:return new Response('unknown',{status:404});
 }
 const result={mode};
 try{
  const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',envVars:[],forceCreate:true,workerTimeoutMs:20000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,s3FsConfig:s3});
  result.created=true;const response=await worker.fetch(request);result.status=response.status;result.body=await response.text();
  await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(1000);
 }catch(error){result.error={name:error.name,message:error.message}}
 result.observations=observations;return Response.json(result);
});
