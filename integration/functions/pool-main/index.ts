const options = (service = "pool-user", forceCreate = false) => ({
  servicePath: `/app/functions/${service}`, forceCreate,
  workerTimeoutMs: 0, cpuTimeSoftLimitMs: 0, cpuTimeHardLimitMs: 0,
  memoryLimitMb: 150,
});
const create = (service = "pool-user", force = false) => EdgeRuntime.userWorkers.create(options(service, force));
let oneshot;
let capacity;
async function invoke(request, worker, state = true) {
  try {
    const forwarded = new Request(`http://pool/${state ? "conformance/state" : "hello"}`);
    EdgeRuntime.applySupabaseTag(request, forwarded);
    const response = await worker.fetch(forwarded);
    const value = state ? await response.json() : await response.text();
    return {status: response.status, value};
  } catch (error) {
    return {error: error.name, message: error.message};
  }
}
Deno.serve(async (request) => {
  const url = new URL(request.url), mode = url.pathname.slice(1);
  if (mode === "health") return new Response("ready");
  try {
    if (mode === "per-service") {
      const first = await create(), second = await create("hello");
      const reused = await create();
      return Response.json({reused: reused.key === first.key, first: await invoke(request, first), second: await invoke(request, second, false)});
    }
    if (mode === "forced-overflow") {
      const workers = [];
      for (let i = 0; i < 3; i++) workers.push(await create("pool-user", true));
      return Response.json({distinct: new Set(workers.map(worker => worker.key)).size, responses: await Promise.all(workers.map(worker => invoke(request, worker)))});
    }
    if (mode === "rotation") {
      const first = await create("pool-user", true), second = await create("pool-user", true);
      const keys = [];
      for (let i = 0; i < 4; i++) keys.push((await create()).key);
      return Response.json({distinct: new Set(keys).size, known: keys.every(key => key === first.key || key === second.key)});
    }
    if (mode === "reservations" || mode === "concurrent-create") {
      const workers = mode === "concurrent-create" ? await Promise.all([create(), create()]) : [await create(), await create()];
      return Response.json({distinct: new Set(workers.map(worker => worker.key)).size, responses: await Promise.all(workers.map(worker => invoke(request, worker)))});
    }
    if (mode === "default-capacity") {
      const workers = [];
      for (let i = 0; i < Number(url.searchParams.get("slots")); i++) workers.push(await create());
      let completed = false;
      const pending = create().then(worker => { completed = true; return worker; });
      await new Promise(resolve => setTimeout(resolve, 500));
      capacity = {workers, pending};
      return Response.json({completedBeforeRelease: completed, distinct: new Set(workers.map(w => w.key)).size === workers.length});
    }
    if (mode === "default-release") return await capacity.workers[0].fetch(request);
    if (mode === "default-state") {
      capacity.next = await capacity.pending;
      return Response.json({reusedReleased: capacity.workers.some(worker => worker.key === capacity.next.key)});
    }
    if (mode === "default-other") return await capacity.workers[1].fetch(request);
    if (mode === "default-next") return await capacity.next.fetch(request);
    if (mode === "oneshot") {
      const first = await create("pool-user", true);
      let early = false;
      const pending = create("pool-user", true).then(worker => { early = true; return worker; });
      await new Promise(resolve => setTimeout(resolve, 750));
      const completedBeforeRelease = early;
      oneshot = {first, pending};
      return Response.json({completedBeforeRelease});
    }
    // Each oneshot user fetch owns a separate incoming request. Native closes
    // its associated connection when that worker ends, so aggregating multiple
    // oneshot fetch bodies inside one request is not a valid pool oracle.
    if (mode === "oneshot-release") return await oneshot.first.fetch(request);
    if (mode === "oneshot-state") {
      oneshot.second = await oneshot.pending;
      return Response.json({distinct: oneshot.first.key !== oneshot.second.key});
    }
    if (mode === "oneshot-second") return await oneshot.second.fetch(request);
    return new Response("unknown case", {status: 404});
  } catch (error) {
    return Response.json({error: error.name, message: error.message}, {status: 500});
  }
});
