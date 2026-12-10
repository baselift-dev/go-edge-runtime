Deno.serve(async request => {
  const mode = new URL(request.url).pathname.slice(1);
  if (mode === 'health') return new Response('soft-retirement-ready');
  const worker = await EdgeRuntime.userWorkers.create({
    servicePath: '/app/functions/soft-retirement-user',
    workerTimeoutMs: 3000,
    cpuTimeSoftLimitMs: 0,
    cpuTimeHardLimitMs: 0,
  });
  return await worker.fetch(request);
});
