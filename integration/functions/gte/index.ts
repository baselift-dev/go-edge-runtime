const session=new Supabase.ai.Session("gte-small");
Deno.serve(async(req)=>{
 const input=await req.json();
 if(new URL(req.url).searchParams.has("spin")) {
   for(let i=0;i<10000;i++) await session.run(input.prompt);
   return new Response("CPU limit did not stop inference",{status:200});
 }
 const result=await session.run(input.prompt,{mean_pool:input.mean_pool??true,normalize:input.normalize??true});
 return Response.json(result);
});
