Deno.serve(async (request) => {
  const url = new URL(request.url);
  const mode = url.pathname.slice(1);
  const trialNonce = url.searchParams.get("trial") ?? "";
  if (mode === "health") return new Response("ready");
  if (mode === "delay") {
    await new Promise((resolve) => setTimeout(resolve, 25));
    return new Response("delayed");
  }
  const worker = await EdgeRuntime.userWorkers.create({
    servicePath: "/app/functions/runtime-init/user",
    forceCreate: true,
    memoryLimitMb: 128,
    workerTimeoutMs: 15000,
    cpuTimeSoftLimitMs: 0,
    cpuTimeHardLimitMs: 0,
    staticPatterns: ["/app/functions/runtime-init/user/*.txt"],
    envVars: [["MODE", mode], ["TRIAL_NONCE", trialNonce]],
    context: { useReadSyncFileAPI: mode === "timer-warn" },
  });
  return await worker.fetch(request);
});
