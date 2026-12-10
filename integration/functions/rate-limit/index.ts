Deno.serve(async (req: Request) => {
  const url=new URL(req.url);
  const output=[];
  for(let i=0;i<Number(url.searchParams.get("n")??1);i++) {
    try { const response=await fetch("http://127.0.0.1:9000/_internal/upstream"); await response.text(); output.push("ok"); }
    catch(error) { output.push({name:error.name,retry:typeof error.retryAfterMs==="number"&&error.retryAfterMs>=0}); }
  }
  return Response.json(output);
});
