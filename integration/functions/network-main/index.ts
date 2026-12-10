import { handle } from './handler.ts';
Deno.serve(async request => {
  if (new URL(request.url).pathname.startsWith('/user/')) {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: '/app/functions/network-user', memoryLimitMb: 150,
      workerTimeoutMs: 60000, cpuTimeSoftLimitMs: 5000, cpuTimeHardLimitMs: 10000,
    });
    return await worker.fetch(request);
  }
  return await handle(request);
});
