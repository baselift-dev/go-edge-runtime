const signal=Object.getOwnPropertyDescriptor(Request.prototype,'signal');
const headers=Object.getOwnPropertyDescriptor(Request.prototype,'headers').get;
const has=Headers.prototype.has,tag=Object.prototype.toString;
const target=Object.getOwnPropertyDescriptor(Event.prototype,'target').get;
let privateRequestSeen=false,privateWorkerSeen=false;
const events=[];
Object.defineProperty(Request.prototype,'signal',{...signal,get(){
 try{if(has.call(headers.call(this),'x-go-edge-token'))privateRequestSeen=true;}catch{}
 return signal.get.call(this);
}});
for(const name of ['dispatchEvent','addEventListener']){
 const method=EventTarget.prototype[name];
 EventTarget.prototype[name]=function(...args){if(tag.call(this)==='[object Worker]')privateWorkerSeen=true;return method.apply(this,args)};
}
// A lazy private Worker must not pass through public EventTarget symbol setters.
for(const symbol of Object.getOwnPropertySymbols(new EventTarget())){
 Object.defineProperty(EventTarget.prototype,symbol,{configurable:true,set(value){
  if(Object.prototype.toString.call(this)==='[object Worker]')privateWorkerSeen=true;
  Object.defineProperty(this,symbol,{value,writable:true,configurable:true});
 }});
}
Object.defineProperty(MessageEvent.prototype,'data',{configurable:true,set(value){
 events.push(this);Object.defineProperty(this,'data',{value,writable:true,configurable:true,enumerable:true});
}});
Deno.serve(async request=>{
 const mode=new URL(request.url).pathname.slice(1);let result;
 const url='http://127.0.0.1:9000';
 if(mode==='fetch'){
  const replies=await Promise.all(Array.from({length:6},async()=>{const r=await fetch(url+'/health');return [r.status,await r.text()]}));
  result={replies};
 }else if(mode==='abort-before'||mode==='abort-inflight'){
  const controller=new AbortController(),marker='private-probe-abort';
  if(mode==='abort-before')controller.abort(marker);else setTimeout(()=>controller.abort(marker),5);
  let aborted=false;try{const r=await fetch(url+'/slow',{signal:controller.signal});await r.text()}catch(e){aborted=e===marker;}
  const next=await fetch(url+'/health');result={aborted,recovered:next.status===200&&await next.text()==='ready'};
 }else if(mode==='rate'){
  const first=await fetch(url+'/health');await first.text();let second;
  try{await fetch(url+'/health');second='allowed'}catch(e){second=e.name}
  result={first:first.status,second};
 }else if(mode==='binary'){
  let rejected=false;try{await globalThis[Symbol.for('onnxruntime')].InferenceSession.create(new Uint8Array([1,2,3,4]));}catch{rejected=true}
  result={rejected};
 }else if(mode==='large'){
  const ort=globalThis[Symbol.for('onnxruntime')];
  const model=Uint8Array.from(atob('CAkSGGdvLWVkZ2UtcnVudGltZSBmaXh0dXJlczpgChMKAXgKAXkSBm91dHB1dCIDQWRkEg5nby1lZGdlLXBhcml0eVoQCgF4EgsKCQgBEgUKAxIBTloQCgF5EgsKCQgBEgUKAxIBTmIVCgZvdXRwdXQSCwoJCAESBQoDEgFOQgIQDQ=='),c=>c.charCodeAt(0));
  const session=await ort.InferenceSession.create(model),size=30000;
  const x=new ort.Tensor('float32',Array.from({length:size},(_,i)=>i),[size]);
  const y=new ort.Tensor('float32',new Float32Array(size).fill(1),[size]);
  const output=(await session.run({x,y})).output;
  result={size:output.size,correct:Array.from(output.data).every((v,i)=>v===i+1)};
 }
 for(const event of events)if(tag.call(target.call(event))==='[object Worker]')privateWorkerSeen=true;
 return Response.json({result,privateRequestSeen,privateWorkerSeen});
});
