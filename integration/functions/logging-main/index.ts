Deno.serve(async request => {
  if (new URL(request.url).pathname === "/health") return new Response("ready");
  if (new URL(request.url).pathname === "/user") {
    const worker = await EdgeRuntime.userWorkers.create({servicePath: "/app/functions/logging-user"});
    return await worker.fetch(request);
  }
  console.log("MAIN_LOG_LEVEL_INFO");
  console.warn("MAIN_LOG_LEVEL_WARN");
  console.error("MAIN_LOG_LEVEL_ERROR");
  console.debug("MAIN_LOG_LEVEL_DEBUG");
  return new Response("logged");
});
