// Trusted main fixture: user functions and their resources come only from the
// mounted ESZIP. The Docker consumer has no source mount or network interface.
const archive = await Deno.readFile(Deno.env.get("USER_ESZIP"));
Deno.serve(async (request) => {
  try {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: "/offline-user-service",
      maybeEszip: archive,
      memoryLimitMb: 150,
      workerTimeoutMs: 300000,
      cpuTimeSoftLimitMs: 10000,
      cpuTimeHardLimitMs: 20000,
    });
    return await worker.fetch(request);
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, {
      status: 500,
    });
  }
});
