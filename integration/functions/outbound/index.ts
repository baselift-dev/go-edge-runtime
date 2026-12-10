Deno.serve(async (req: Request) => {
  const u=new URL(req.url);
  const options=u.searchParams.has("ua")?{headers:{"user-agent":u.searchParams.get("ua")!}}:{};
  const result=await fetch("http://127.0.0.1:9000/_internal/upstream",options);
  return Response.json(await result.json());
});
