Deno.serve(async (request: Request) => {
  const url = new URL(request.url);
  if (url.pathname === "/health") return new Response("ready");
  let phase = "create";
  try {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: "/app/functions/cpu-zero-user", forceCreate: true,
      workerTimeoutMs: 0, memoryLimitMb: 150,
      cpuTimeSoftLimitMs: Number(url.searchParams.get("soft")),
      cpuTimeHardLimitMs: Number(url.searchParams.get("hard")),
    });
    phase = "fetch";
    await new Promise(resolve => setTimeout(resolve, 250));
    const input = new Request("http://cpu-zero.test/");
    EdgeRuntime.applySupabaseTag(request, input);
    const response = await worker.fetch(input);
    return Response.json({alive: true, body: await response.text()});
  } catch (error) {
    return Response.json({alive: false, phase, name: error.name, message: error.message});
  }
});
