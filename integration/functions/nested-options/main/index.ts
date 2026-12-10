Deno.serve(async request => {
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('ready');
 let observations=0;
 const options={servicePath:'/app/probe/user',envVars:[],forceCreate:true,workerTimeoutMs:10000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0};
 switch(mode){
 case 'tmp-unknown':options.tmpFsConfig={unknown:true};break;
 case 'tmp-toJSON':options.tmpFsConfig={toJSON(){observations++;return {}}};break;
 case 'tmp-boxed-prefix':options.tmpFsConfig={prefix:new String('test-')};break;
 case 'tmp-quota-bigint':options.tmpFsConfig={quota:32n};break;
 case 'tmp-quota-negative':options.tmpFsConfig={quota:-1};break;
 case 'tmp-quota-fraction':options.tmpFsConfig={quota:32.5};break;
 case 'tmp-quota-string':options.tmpFsConfig={quota:'32'};break;
 case 'permissions-unknown':options.permissions={unknown:true};break;
 case 'permissions-toJSON':options.permissions={toJSON(){observations++;return {}}};break;
 case 'permissions-boxed-env':options.permissions={allow_env:[new String('OPTION_TEST')]};break;
 case 'permissions-all-string':options.permissions={allow_all:'false'};break;
 case 'permissions-env-null':options.permissions={allow_env:null};break;
 case 'otel-toJSON':options.otelConfig={toJSON(){observations++;return {}}};break;
 case 'otel-metrics-string':options.otelConfig={metrics_enabled:'true'};break;
 case 'rate-toJSON':options.traceRateLimitOptions={key:'test',rules:[],toJSON(){observations++;return {key:'test',rules:[]}}};break;
 case 'rate-boxed-key':options.traceRateLimitOptions={key:new String('test'),rules:[]};break;
 case 'tmp-quota-null':options.tmpFsConfig={quota:null};break;
 case 'tmp-quota-max':options.tmpFsConfig={quota:(1n<<64n)-1n};break;
 case 'tmp-known-getter':options.tmpFsConfig={get quota(){observations++;return 32n}};break;
 case 'tmp-array':options.tmpFsConfig=[];break;
 case 'tmp-number':options.tmpFsConfig=1;break;
 case 'permissions-unknown-getter':options.permissions={get unknown(){observations++;return 1}};break;
 case 'permissions-array':options.permissions=[];break;
 case 'otel-known-getter':options.otelConfig={get metrics_enabled(){observations++;return 'true'}};break;
 case 'otel-unknown-getter':options.otelConfig={get unknown(){observations++;return 1}};break;
 case 'otel-console-object':options.otelConfig={console:{Ignore:123}};break;
 case 'otel-console-null':options.otelConfig={console:null};break;
 case 'otel-array':options.otelConfig=[];break;
 case 'otel-propagator-boxed':options.otelConfig={propagators:[new String('TraceContext')]};break;
 case 'otel-propagator-null':options.otelConfig={propagators:null};break;
 case 'rate-budget-numbers':options.traceRateLimitOptions={key:'test',rules:[{matches:'example',ttl:32n,budget:{local:(1n<<32n)+5n,global:4.9}}]};break;
 case 'rate-rule-missing':options.traceRateLimitOptions={key:'test',rules:[{}]};break;
 default:return new Response('unknown',{status:404});
 }
 const result={mode};
 try{
  const worker=await EdgeRuntime.userWorkers.create(options);result.created=true;
  const response=await worker.fetch(request);result.status=response.status;result.body=await response.text();
  await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(1000);
 }catch(error){result.error={name:error.name,message:error.message}}
 result.observations=observations;return Response.json(result);
});
