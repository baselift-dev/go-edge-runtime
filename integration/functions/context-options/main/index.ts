Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);if(mode==='health')return new Response('ready');
 let observations=0;let context={exposeRequestTraceId:true,shouldBootstrapMockFnThrowError:true};
 switch(mode){
 case 'plain':break;
 case 'map':context=new Map(Object.entries(context));break;
 case 'map-undefined':context=new Map([['exposeRequestTraceId',undefined],['shouldBootstrapMockFnThrowError',true]]);break;
 case 'map-number-key':context=new Map([[42,true]]);break;
 case 'map-boxed-key':context=new Map([[new String('exposeRequestTraceId'),true]]);break;
 case 'map-method':context=new Map(Object.entries(context));context.entries=()=>{observations++;throw Error('unexpected entries')};break;
 case 'toJSON':context.toJSON=()=>{observations++;return {}};break;
 case 'nested-toJSON':context.unknown={toJSON(){observations++;return 'changed'}};break;
 case 'getter':Object.defineProperty(context,'exposeRequestTraceId',{enumerable:true,get(){observations++;return true}});break;
 case 'unknown-getter':Object.defineProperty(context,'unknown',{enumerable:true,get(){observations++;return 42}});break;
 case 'nonenum':context={};Object.defineProperty(context,'exposeRequestTraceId',{value:true});break;
 case 'inherited':context=Object.create(context);break;
 case 'null':context=null;break;
 case 'number':context=42;break;
 case 'string':context='hello';break;
 case 'boxed':context=new String('hello');break;
 case 'undefined':context.unknown=undefined;break;
 case 'bigint':context.unknown=1n;break;
 case 'nan':context.unknown=NaN;break;
 case 'bytes':context.unknown=new Uint8Array([1,2,3]);break;
 case 'array':context.unknown=[undefined,NaN,Infinity];break;
 case 'symbol-key':context[Symbol('ignored')]=1n;break;
 default:return new Response('unknown',{status:404});
 }
 const result={mode};try{
 const worker=await EdgeRuntime.userWorkers.create({servicePath:'/app/probe/user',forceCreate:true,workerTimeoutMs:20000,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,context});
 result.created=true;const response=await worker.fetch(request);result.status=response.status;result.body=await response.json();await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(1000);
 }catch(error){result.error={name:error.name,message:error.message}}
 result.observations=observations;return Response.json(result);
});
