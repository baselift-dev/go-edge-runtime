const options = {
  servicePath: "/app/functions/cleanup-user", workerTimeoutMs: 0,
  cpuTimeSoftLimitMs: 0, cpuTimeHardLimitMs: 0, memoryLimitMb: 150,
};
let worker;
Deno.serve(async (request) => {
  const url = new URL(request.url);
  if (url.pathname === "/health") return new Response("ready");
  if (url.pathname === "/create") {
    if (url.searchParams.has("legacy")) options.maybeEntrypoint = "file:///app/functions/cleanup-user/legacy.ts";
    worker = await EdgeRuntime.userWorkers.create(options);
    return Response.json({created: true});
  }
  if (url.pathname === "/cleanup") {
    const start = performance.now();
    const count = await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(Number(url.searchParams.get("timeout")));
    return Response.json({count, elapsedMs: performance.now() - start});
  }
  if (url.pathname === "/identity") {
    const current = await EdgeRuntime.userWorkers.create(options);
    return Response.json({same: worker.key === current.key});
  }
  return await worker.fetch(request);
});
