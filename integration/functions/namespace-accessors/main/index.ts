import { inspect } from '../inspect.ts';
const boot = inspect();
Deno.serve(async request => {
  const path = new URL(request.url).pathname;
  if (path === '/health') return new Response('ready');
  if (path === '/main') return Response.json({boot, request:inspect()});
  const worker = await EdgeRuntime.userWorkers.create({
    servicePath:'/app/probe/user', envVars:[], cpuTimeSoftLimitMs:0,
    cpuTimeHardLimitMs:0, workerTimeoutMs:30000, memoryLimitMb:128,
  });
  return await worker.fetch(request);
});
