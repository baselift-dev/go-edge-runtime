package runtime

import "testing"

func TestWorkerCannotRecoverPrivateEngineNamespace(t *testing.T) {
	m, root := fixtureManager(t, `
 const boot = typeof Deno.internal === "undefined" && typeof Deno.core === "undefined" &&
   !Object.getOwnPropertySymbols(Deno).some(key => Deno[key]?.core);
 Deno.serve(() => Response.json({boot, request: typeof Deno.internal === "undefined" &&
   typeof Deno.core === "undefined" && !Object.getOwnPropertySymbols(Deno).some(key => Deno[key]?.core)}));`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	response := invokeTest(t, m, w)
	if response.Code != 200 || response.Body.String() != `{"boot":true,"request":true}` {
		t.Fatalf("private engine namespace exposed: %d %s", response.Code, response.Body.String())
	}
}

func TestPublicNamespaceDescriptors(t *testing.T) {
	m, root := fixtureManager(t, `
 function check() {
  for (const name of ["Deno","EdgeRuntime","Supabase"]) {
   const descriptor=Object.getOwnPropertyDescriptor(globalThis,name);
   const previous=globalThis[name];let rejected=false;
   try { globalThis[name]={probe:true}; } catch(error) { rejected=error.name==="TypeError"; }
   const stable=globalThis[name]===previous;
   Object.defineProperty(globalThis,name,descriptor);
   if(!rejected || !stable || !descriptor.configurable)return false;
   if(name==="Deno") {if(descriptor.writable!==false || !descriptor.enumerable)return false;}
   else if(typeof descriptor.get!=="function" || descriptor.set!==undefined || descriptor.enumerable || "value" in descriptor)return false;
  }
  return true;
 }
 const boot=check();Deno.serve(()=>Response.json({boot,request:check()}));`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	response := invokeTest(t, m, w)
	if response.Code != 200 || response.Body.String() != `{"boot":true,"request":true}` {
		t.Fatalf("public namespace descriptors: %d %s", response.Code, response.Body.String())
	}
}
