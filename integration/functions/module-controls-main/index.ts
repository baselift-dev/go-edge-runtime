function workerOptions(servicePath: string) {
  return {
    servicePath,
    memoryLimitMb: 150,
    workerTimeoutMs: 300000,
    cpuTimeSoftLimitMs: 10000,
    cpuTimeHardLimitMs: 20000,
    noModuleCache: false,
    forceCreate: true,
    envVars: [],
  };
}

Deno.serve(async (request: Request) => {
  const url = new URL(request.url);
  if (url.pathname === "/health") return new Response("ready");
  if (url.pathname === "/remote-module.ts") {
    return new Response('export default "remote-module";', {
      headers: { "content-type": "application/typescript" },
    });
  }
  try {
    const mode = url.pathname.slice(1);
    let options: any;
    if (mode === "no-npm" || mode === "discover-package") {
      options = workerOptions("/app/functions/module-controls-npm");
      options.noNpm = mode === "no-npm" ? true : null;
    } else if (mode === "remote-allowed" || mode === "remote-blocked") {
      options = workerOptions("/app/functions/module-controls-remote");
      options.allowRemoteModules = mode === "remote-allowed";
    } else if (mode === "run-allowed" || mode === "run-blocked") {
      options = workerOptions("/app/functions/module-controls-command");
      options.permissions = {
        allow_all: false,
        allow_env: [],
        allow_net: null,
        allow_read: [],
        allow_write: [],
        allow_import: [],
        allow_sys: ["hostname"],
        allow_run: mode === "run-allowed" ? ["/bin/echo"] : ["/bin/false"],
      };
    } else if (mode === "allow-all") {
      options = workerOptions("/app/functions/module-controls-all");
      options.permissions = { allow_all: true };
    } else if (mode === "loopback") {
      options = workerOptions("/app/functions/module-controls-loopback");
    } else if (mode.startsWith("net-")) {
      options = workerOptions("/app/functions/module-controls-net");
      const common = {
        allow_all: false,
        allow_env: [],
        allow_read: [],
        allow_write: [],
        allow_import: [],
        allow_sys: ["hostname"],
      };
      if (mode === "net-all") {
        options.permissions = { ...common, allow_net: [], deny_net: null };
      } else if (mode === "net-allowed") {
        options.permissions = {
          ...common,
          allow_net: ["module-controls-echo:8080"],
          deny_net: null,
        };
      } else if (mode === "net-blocked") {
        options.permissions = {
          ...common,
          allow_net: ["blocked.invalid"],
          deny_net: null,
        };
      } else if (mode === "net-none") {
        options.permissions = { ...common, allow_net: null, deny_net: [] };
      } else throw new Error("unknown mode");
    } else throw new Error("unknown mode");
    const worker = await EdgeRuntime.userWorkers.create(options);
    return await worker.fetch(request);
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, {
      status: 500,
    });
  }
});
