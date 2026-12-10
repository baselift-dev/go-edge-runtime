Deno.serve(()=>{let mock='returned';try{Deno.kill(0,'SIGTERM')}catch(error){mock=error.name+': '+error.message}return Response.json({trace:typeof globalThis.getRequestTraceId,mock})});
