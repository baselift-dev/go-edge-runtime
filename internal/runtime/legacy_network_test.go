package runtime

import (
	"path/filepath"
	"testing"
)

func TestLegacyNetworkCapabilitiesAreNotExported(t *testing.T) {
	m, root := fixtureManager(t, `
const base=new URL(Deno.env.get("ENGINE_MODULES_RELATIVE"),import.meta.url).href;
const network=await import(base+"/legacy-network.js");
let sealed=false;try{network.initializeLegacyNetwork(()=>{})}catch(e){sealed=e.message.includes("already initialized")}
const listener=Deno.listen({port:8080});
for await(const conn of listener){
 const http=Deno.serveHttp(conn);
 const result={sealed,constructors:0,symbols:Object.getOwnPropertySymbols(conn).length};
 for(const obj of [listener,conn,http])try{new obj.constructor(1)}catch(e){if(e.name==="TypeError")result.constructors++}
 for(;;){const event=await Object.getPrototypeOf(http).nextRequest.call(http);if(!event)break;
 result.auth=event.request.headers.has("x-go-edge-token");result.privateURL=event.request.headers.has("x-go-edge-url");
 await event.respondWith(Response.json(result));}
}`, 2)
	relative, err := filepath.Rel(root, filepath.Dir(m.bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	worker := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ENGINE_MODULES_RELATIVE", relative}}})
	response := invokeTest(t, m, worker)
	if response.Code != 200 || response.Body.String() != `{"sealed":true,"constructors":3,"symbols":0,"auth":false,"privateURL":false}` {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
}
