async function handle(request: Request) {
  const url = new URL(request.url);
  if (url.pathname.endsWith("/delay")) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    return new Response("delayed");
  }
  if (url.pathname.endsWith("/echo")) {
    return new Response(await request.text());
  }
  if (url.pathname.endsWith("/first-stream")) {
    return new Response(new ReadableStream({
      async start(controller) {
        await new Promise((resolve) => setTimeout(resolve, 500));
        controller.enqueue(new TextEncoder().encode("late"));
        controller.close();
      },
    }));
  }
  if (url.pathname.endsWith("/stream")) {
    return new Response(new ReadableStream({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode("first"));
        await new Promise((resolve) => setTimeout(resolve, 500));
        controller.enqueue(new TextEncoder().encode("late"));
        controller.close();
      },
    }));
  }
  return new Response("ready");
}

Deno.serve(async (request: Request) => {
  if (!new URL(request.url).pathname.startsWith("/user/")) {
    return await handle(request);
  }
  try {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: "/app/functions/request-timeout-user",
      memoryLimitMb: 150,
      workerTimeoutMs: 300000,
      cpuTimeSoftLimitMs: 10000,
      cpuTimeHardLimitMs: 20000,
      noModuleCache: false,
      envVars: [],
    });
    return await worker.fetch(request);
  } catch (error) {
    return Response.json(
      { name: error.name, message: error.message },
      { status: error.name === "WorkerRequestIdleTimeout" ? 504 : 500 },
    );
  }
});
