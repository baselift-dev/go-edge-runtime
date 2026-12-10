const mode=Deno.env.get('MODE');
console.log('PRELISTENER_STARTED '+mode);
if(mode==='pending'){await new Promise(()=>{});}
if(mode==='timer'){await new Promise(r=>setTimeout(r,20000));}
if(mode==='background'){EdgeRuntime.waitUntil(new Promise(r=>setTimeout(r,20000)));await new Promise(()=>{});}
if(mode==='busy'){while(true){}}
