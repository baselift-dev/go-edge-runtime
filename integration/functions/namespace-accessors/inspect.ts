export function inspect() {
 const result={};
 for(const name of ['Deno','EdgeRuntime','Supabase']) {
  const descriptor=Object.getOwnPropertyDescriptor(globalThis,name);
  const previous=globalThis[name];let assignment='accepted';
  try { globalThis[name]={probe:true}; } catch(error) { assignment=error.name; }
  const stable=globalThis[name]===previous;
  Object.defineProperty(globalThis,name,descriptor);
  result[name]={getter:typeof descriptor.get,setter:typeof descriptor.set,enumerable:descriptor.enumerable,configurable:descriptor.configurable,writable:descriptor.writable??null,stable,assignment};
 }
 for(const key of ['TRACING_ENABLED','METRICS_ENABLED']) {
  const descriptor=Object.getOwnPropertyDescriptor(EdgeRuntime,key);
  if(descriptor) {
   let assignment='accepted';try{EdgeRuntime[key]=false;}catch(error){assignment=error.name;}
   Object.defineProperty(EdgeRuntime,key,descriptor);
   result[key]={getter:typeof descriptor.get,writable:descriptor.writable??null,assignment};
  }
 }
 return result;
}
