// HTTP instrumentation around the independent engine's actual request path.
import {builtinTracer, ContextManager, enterSpan, currentSnapshot, restoreSnapshot, PROPAGATORS, TRACING_ENABLED} from "./telemetry.ts";
const NativeResponse = Response;
const NativeStream = ReadableStream;
const NativeURL = URL;
function requestAttributes(span, request) {
  span.updateName(request.method);
  span.setAttribute("http.request.method", request.method);
  span.setAttribute("url.full", request.url);
  try {
    const url = new NativeURL(request.url);
    span.setAttribute("url.scheme", url.protocol.slice(0,-1));
    span.setAttribute("url.path", url.pathname);
    span.setAttribute("url.query", url.search.slice(1));
  } catch { span.setAttribute("url.parse_error", "true"); }
}
function responseAttributes(span, response) {
  span.setAttribute("http.response.status_code", String(response.status));
  if (response.status >= 400) {
    span.setAttribute("error.type", String(response.status));
    span.setStatus({code:2,message:response.statusText});
  }
}
export async function instrumentRequest(request, invoke) {
  if (!TRACING_ENABLED) return await invoke();
  let context = ContextManager.active();
  for (const p of PROPAGATORS) context = p.extract(context, request.headers, {get:(h,k)=>h.get(k),keys:h=>[...h.keys()]});
  const span = builtinTracer().startSpan("deno.serve", {kind:1}, context);
  requestAttributes(span, request);
  const snapshot = currentSnapshot();
  enterSpan(span);
  try {
    const response = await invoke();
    responseAttributes(span, response);
    if (!response.body || response.status === 101) {span.end();return response;}
    const reader = response.body.getReader();
    const body = new NativeStream({
      async pull(controller) {
        try {const {done,value}=await reader.read();if(done){span.end();controller.close();reader.releaseLock();}else controller.enqueue(value);}
        catch(error){span.end();controller.error(error);}
      },
      async cancel(reason) {try{await reader.cancel(reason);}finally{span.end();}},
    });
    return new NativeResponse(body, {status:response.status,statusText:response.statusText,headers:response.headers});
  } catch(error) {span.end();throw error;}
  finally {restoreSnapshot(snapshot);}
}
export async function instrumentFetch(request, invoke) {
  if (!TRACING_ENABLED) return await invoke();
  const span = builtinTracer().startSpan("fetch", {kind:2});
  const snapshot = currentSnapshot();
  enterSpan(span);
  requestAttributes(span,request);
  for(const p of PROPAGATORS) p.inject(ContextManager.active(),request.headers,{set:(h,k,v)=>h.set(k,v)});
  try {const response=await invoke();responseAttributes(span,response);return response;}
  finally {span.end();restoreSnapshot(snapshot);}
}
export async function instrumentCreate(invoke) {
  if (!TRACING_ENABLED) return await invoke();
  return await builtinTracer().startActiveSpan("edge_runtime.user_worker.create", async span => {
    try {const result=await invoke();span.setAttribute("worker.id",result.key);span.setAttribute("worker.reused",result.reused);return result;}
    catch(error){span.setStatus({code:2,message:error.message});throw error;}
    finally{span.end();}
  });
}
// The native serde-v8 conversion validates these fields before its asynchronous
// op. JSON serialization cannot preserve invalid undefined/function values.
