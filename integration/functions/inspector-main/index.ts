let worker;
Deno.serve(async request => {
  const path = new URL(request.url).pathname;
  if (path === "/health") return new Response("ready");
  if (path === "/create" || path === "/create-commonjs" || path === "/create-cjs-entry") {
    worker = await EdgeRuntime.userWorkers.create({
      servicePath: path === "/create-commonjs"
        ? "/app/functions/inspector-commonjs"
        : path === "/create-cjs-entry"
        ? "/app/functions/inspector-cjs-entry"
        : "/app/functions/inspector-user",
      workerTimeoutMs: 0,
      cpuTimeSoftLimitMs: 0, cpuTimeHardLimitMs: 0,
    });
    return new Response("created");
  }
  const input = new Request("http://inspector.test/");
  EdgeRuntime.applySupabaseTag(request, input);
  return await worker.fetch(input);
});
