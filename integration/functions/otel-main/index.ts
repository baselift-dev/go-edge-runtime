Deno.serve(async request => {
  const path = new URL(request.url).pathname;
  if (path === '/health') return new Response('otel-fixture-ready');
  const options = JSON.parse(Deno.env.get('OTEL_FIXTURE_OPTIONS') ?? '{}');
  try {
    const worker = await EdgeRuntime.userWorkers.create({servicePath:'/app/functions/otel-user',workerTimeoutMs:0,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0,forceCreate:false,...options});
    const forwarded = new Request(request.url, {headers:request.headers});
    EdgeRuntime.applySupabaseTag(request, forwarded);
    return await worker.fetch(forwarded);
  } catch (error) { return Response.json({phase:'create-or-fetch',name:error.name,message:error.message}, {status:500}); }
});
