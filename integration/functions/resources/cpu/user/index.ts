const mode=Deno.env.get('MODE');
function spin(milliseconds){const end=performance.now()+milliseconds;while(performance.now()<end){}}
Deno.serve(async()=>{
 if(mode==='later-alarm'){spin(65);await new Promise(resolve=>setTimeout(resolve,20));while(true){}}
 if(mode==='yielded'){while(true){spin(30);await new Promise(resolve=>setTimeout(resolve,5));}}
 while(true){}
});
