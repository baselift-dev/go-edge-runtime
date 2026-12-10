Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='health')return new Response('options-ready');
 let observations=0;let restore=()=>{};
 const options={servicePath:'/app/functions/worker-options-user',forceCreate:true,workerTimeoutMs:0,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0};
 switch(mode){
  case 'cpu-bigint':options.cpuTimeSoftLimitMs=options.cpuTimeHardLimitMs=(1n<<64n)-1n;break;
  case 'wall-infinity':options.workerTimeoutMs=Infinity;break;
  case 'wall-wrap-bigint':options.workerTimeoutMs=-1n;break;
  case 'no-module-undefined':options.noModuleCache=undefined;break;
  case 'env-undefined':options.envVars=undefined;break;
  case 'force-undefined':options.forceCreate=undefined;break;
  case 'remote-undefined':options.allowRemoteModules=undefined;break;
  case 'env-number':options.envVars=[['OPTION_TEST',42]];break;
  case 'env-toJSON':options.envVars=[['OPTION_TEST','v']];options.envVars.toJSON=()=>{observations++;return []};break;
  case 'env-prototype-toJSON':options.envVars=[['OPTION_TEST','v']];Array.prototype.toJSON=()=>{observations++;return []};restore=()=>{delete Array.prototype.toJSON};break;
  case 'unknown': options.unknown=true;break;
  case 'toJSON': options.toJSON=()=>{observations++;return {}};break;
  case 'missing-path':delete options.servicePath;break;
  case 'null-path':options.servicePath=null;break;
  case 'boxed-path':options.servicePath=new String(options.servicePath);break;
  case 'wall-large-per-request': case 'wall-large':options.workerTimeoutMs=9000000000000;break;
  case 'wall-bigint':options.workerTimeoutMs=9000000000000n;break;
  case 'wall-negative':options.workerTimeoutMs=-1;break;
  case 'wall-nan':options.workerTimeoutMs=NaN;break;
  case 'wall-string':options.workerTimeoutMs='200000';break;
  case 'wall-fraction':options.workerTimeoutMs=200000.9;break;
  case 'boolean-null':options.noModuleCache=null;break;
  case 'boolean-string':options.noModuleCache='false';break;
  case 'env-null':options.envVars=null;break;
  case 'env-short':options.envVars=[['OPTION_TEST']];break;
  case 'env-long':options.envVars=[['OPTION_TEST','v','extra']];break;
  case 'env-object':options.envVars=[{0:'OPTION_TEST',1:'v'}];break;
  case 'env-boxed':options.envVars=[[new String('OPTION_TEST'),new String('v')]];break;
 }
 const result={mode};
 try{
  const worker=await EdgeRuntime.userWorkers.create(options);
  restore();result.created=true;
  await new Promise(resolve=>setTimeout(resolve,120));
  const response=await worker.fetch(request);
  result.status=response.status;result.body=await response.text();
 }catch(error){result.error={name:error.name,message:error.message}}
 restore();result.observations=observations;
 return Response.json(result);
});
