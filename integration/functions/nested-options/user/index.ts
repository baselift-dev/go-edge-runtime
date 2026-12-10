Deno.serve(async request => {
 const mode=new URL(request.url).pathname.slice(1);
 if(mode==='tmp-quota-max'||mode==='tmp-quota-null')await Deno.writeTextFile('/tmp/large-quota','ok');
 if(['tmp-quota-bigint','tmp-quota-fraction','tmp-known-getter','tmp-quota-negative'].includes(mode)) {
  if(mode!=='tmp-quota-negative')await Deno.writeTextFile('/tmp/full','x'.repeat(32));
  let blocked=false;
  try { await Deno.writeTextFile('/tmp/overflow','x') } catch(error) { blocked=error.message.includes('filesystem quota exceeded') }
  if(!blocked)throw new Error('temporary quota not enforced');
 }
 return new Response('ok');
});
