Deno.serve(async (req: Request) => {
  const url=new URL(req.url);
  const model=url.searchParams.get("model")??"test-model";
  const mode=url.searchParams.get("mode")??"ollama";
  const stream=url.searchParams.has("stream");
  const session=new Supabase.ai.Session(model);
  const value=await session.run(mode==="ollama"?"hello":{messages:[{role:"user",content:"hello"}]},{mode,stream});
  if(stream){const messages=[];for await(const message of value)messages.push(message);return Response.json(messages)}
  return Response.json(value);
});
