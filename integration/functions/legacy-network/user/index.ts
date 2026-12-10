const mode=Deno.env.get('MODE');
const listener=Deno.listen({port:8080});
for await(const conn of listener){
 const result={listenerAddr:listener.addr,localAddr:conn.localAddr,remoteAddr:conn.remoteAddr};
 if(mode==='zero')result.zero=await conn.read(new Uint8Array());
 if(mode==='socket-options'){
  result.errors=[];for(const fn of [()=>conn.setNoDelay(),()=>conn.setKeepAlive()])try{fn();result.errors.push('accepted')}catch(error){result.errors.push(error.name)}
 }
 if(mode==='hardening'){
  result.blocked=[];
  for(const [name,fn] of Object.entries({read:()=>conn.read(new Uint8Array(1)),write:()=>conn.write(new Uint8Array(1)),closeWrite:()=>conn.closeWrite(),readable:()=>conn.readable,writable:()=>conn.writable,prototypeRead:()=>Object.getPrototypeOf(conn).read.call(conn,new Uint8Array(1))})){
   try{await fn();result.blocked.push([name,'accepted'])}catch(error){result.blocked.push([name,error.name])}
  }
  result.construct=[];for(const object of [listener,conn])try{new object.constructor(1);result.construct.push('accepted')}catch(error){result.construct.push(error.name)}
  result.connectionSymbols=Object.getOwnPropertySymbols(conn).length;
 }
 const http=Deno.serveHttp(conn);
 result.names=[listener.constructor.name,conn.constructor.name,http.constructor.name];result.ridType=typeof http.rid;
 if(mode==='hardening')try{new http.constructor(1);result.construct.push('accepted')}catch(error){result.construct.push(error.name)}
 for(;;){
  const event=mode==='hardening'?await Object.getPrototypeOf(http).nextRequest.call(http):await http.nextRequest();
  if(!event)break;
  if(mode==='upload'){const body=await event.request.text();await event.respondWith(new Response(body));continue;}
  if(mode==='stream'){let n=0;const encoder=new TextEncoder();const stream=new ReadableStream({async pull(controller){if(n===3){controller.close();return;}if(n)await new Promise(resolve=>setTimeout(resolve,100));controller.enqueue(encoder.encode('chunk-'+n+++'\n'));}});await event.respondWith(new Response(stream));continue;}
  if(mode==='websocket'){
   const {socket,response}=Deno.upgradeWebSocket(event.request);socket.onmessage=event=>socket.send(event.data);await event.respondWith(response);continue;
  }

  result.privateAuthenticationPresent=event.request.headers.has('x-go-edge-token');result.privateURLPresent=event.request.headers.has('x-go-edge-url');
  result.path=new URL(event.request.url).pathname;
  await event.respondWith(Response.json(result));
 }
}
