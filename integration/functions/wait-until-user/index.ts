const instance=crypto.randomUUID();
let completed=false;
Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='identity')return Response.json({instance});
 if(mode==='state')return Response.json({completed});
 const result={instance,mode,getters:0,calls:0};
 let value;
 switch(mode){
 case 'undefined': value=undefined; break;
 case 'null': value=null; break;
 case 'number': value=42; break;
 case 'plain': value={plain:true}; break;
 case 'thenable': value={get then(){result.getters++;return resolve=>{result.calls++;resolve('value')}}};break;
 case 'throwing-then': value={get then(){result.getters++;throw new Error('then getter')}};break;
 case 'species': value=new Promise(resolve=>setTimeout(resolve,20));Object.defineProperty(value,'constructor',{get(){result.getters++;throw new Error('constructor getter')}});break;
 case 'resolved': value=Promise.resolve('ready');break;
 case 'subclass': value=new (class extends Promise {static get [Symbol.species](){result.getters++;throw new Error('species getter')}})(resolve=>setTimeout(resolve,20));break;
 case 'proxy': value=new Proxy(Promise.resolve('ready'),{});break;
 case 'rejected': value=Promise.reject(new Error('handled rejection'));value.catch(()=>{});break;
 case 'rejecting': value=new Promise((_,reject)=>setTimeout(()=>reject(new Error('unhandled background')),20));break;
 case 'handled': value=new Promise((_,reject)=>setTimeout(()=>reject(new Error('handled background')),20));value.catch(()=>{});break;
 case 'adopted': value=new Promise(resolve=>setTimeout(()=>resolve(new Promise(done=>setTimeout(()=>{completed=true;done()},2000))),20));break;
 case 'long-pending': value=new Promise(resolve=>setTimeout(()=>{completed=true;resolve()},2000));break;
 case 'duplicate': case 'pending': value=new Promise(resolve=>setTimeout(resolve,20));break;
 default: return new Response('unknown case',{status:400});
 }
 try {result.same=EdgeRuntime.waitUntil(value)===value;if(mode==='duplicate')EdgeRuntime.waitUntil(value);}
 catch(error){result.error={name:error.name,message:error.message};}
 await Promise.resolve();await Promise.resolve();
 return Response.json(result);
});
