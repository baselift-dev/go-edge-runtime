Deno.serve(async request=>{
 const results=[];const mode=new URL(request.url).pathname.slice(1);
 for(let i=0;i<(mode==='expiry'?3:2);i++){
  if(i===2)await new Promise(resolve=>setTimeout(resolve,1200));
  try{const r=await fetch(Deno.env.get('RATE_WINDOW_TEST_URL')+'/target');results.push({status:r.status,body:await r.text()})}
  catch(error){results.push({name:error.name,message:error.message,retryAfterMs:error.retryAfterMs??null})}
 }
 return Response.json(results);
});
