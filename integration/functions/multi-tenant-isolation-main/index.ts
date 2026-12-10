type ProbeConfig = {
  controlPort: number;
  hostPort: number;
  crossWorkerPort?: number;
};

let tenantBWorker: any;
let tenantBConfig = "";
let dnsWorker: any;
let dnsWorkerConfig = "";

function requiredPort(url: URL, name: string): number {
  const value = Number(url.searchParams.get(name));
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new TypeError(`invalid ${name}`);
  }
  return value;
}

function configFrom(url: URL): ProbeConfig {
  const config: ProbeConfig = {
    controlPort: requiredPort(url, "controlPort"),
    hostPort: requiredPort(url, "hostPort"),
  };
  if (url.searchParams.has("crossWorkerPort")) {
    config.crossWorkerPort = requiredPort(url, "crossWorkerPort");
  }
  return config;
}

function workerOptions(servicePath: string, tenant: "a" | "b", config: ProbeConfig, workerTimeoutMs = 30000) {
  const allowNet = [
    "redirector:8080",
    "rebind-loopback.test:9101",
    `rebind-control.test:${config.controlPort}`,
    "rebind-tenant.test:8080",
    "rebind-control-plane.test:8080",
    "rebind-metadata.test:8080",
    "dynamic-rebind.test",
    `host-probe.test:${config.hostPort}`,
  ];
  return {
    servicePath,
    memoryLimitMb: 96,
    workerTimeoutMs,
    cpuTimeSoftLimitMs: 5000,
    cpuTimeHardLimitMs: 10000,
    forceCreate: true,
    envVars: [
      ["TENANT_ID", tenant],
      ["OWN_SECRET", `tenant-${tenant}-env`],
      ["CONTROL_PORT", String(config.controlPort)],
      ["HOST_PORT", String(config.hostPort)],
      ["CROSS_WORKER_PORT", config.crossWorkerPort ? String(config.crossWorkerPort) : ""],
    ],
    permissions: {
      allow_all: false,
      allow_env: [
        "TENANT_ID", "OWN_SECRET", "CONTROL_PORT", "HOST_PORT", "CROSS_WORKER_PORT",
        "TENANT_A_SECRET", "TENANT_B_SECRET", "MAIN_ONLY_SECRET",
      ],
      allow_net: allowNet,
      deny_net: null,
      allow_read: null,
      allow_write: null,
      allow_import: null,
      allow_sys: ["hostname"],
    },
  };
}

async function createTenant(tenant: "a" | "b", config: ProbeConfig, workerTimeoutMs = 30000) {
  return await EdgeRuntime.userWorkers.create(workerOptions(
    `/app/functions/multi-tenant-isolation-${tenant}`,
    tenant,
    config,
    workerTimeoutMs,
  ));
}

async function invoke(worker: any, request: Request, path = "/probe") {
  const forwarded = new Request(`http://tenant.invalid${path}`, {
    headers: request.headers,
  });
  const response = await worker.fetch(forwarded);
  if (!response.ok) throw new Error(`tenant worker returned ${response.status}: ${await response.text()}`);
  return await response.json();
}

Deno.serve(async (request: Request) => {
  const url = new URL(request.url);
  if (url.pathname === "/health") return new Response("ready");
  try {
    const config = configFrom(url);
    if (url.pathname === "/prepare-b") {
      const serialized = JSON.stringify(config);
      if (!tenantBWorker || tenantBConfig !== serialized) {
        tenantBWorker = await createTenant("b", config);
        tenantBConfig = serialized;
      }
      const ready = await invoke(tenantBWorker, request, "/ready");
      return Response.json({ ready });
    }
    if (url.pathname === "/dns-probe") {
      const serialized = JSON.stringify(config);
      if (!dnsWorker || dnsWorkerConfig !== serialized) {
        // This worker must remain the same instance across all low-TTL answer
        // changes; the matrix deliberately runs longer than the ordinary
        // isolation worker lifetime.
        dnsWorker = await createTenant("a", config, 120000);
        dnsWorkerConfig = serialized;
      }
      return Response.json(await invoke(dnsWorker, request, url.pathname + url.search));
    }
    if (url.pathname !== "/probe") return new Response("not found", { status: 404 });
    if (!tenantBWorker) throw new Error("tenant B was not prepared");
    const tenantA = await createTenant("a", config);
    const [aFirst, bFirst] = await Promise.all([
      invoke(tenantA, request),
      invoke(tenantBWorker, request),
    ]);
    const [aSecond, bSecond] = await Promise.all([
      invoke(tenantA, request),
      invoke(tenantBWorker, request),
    ]);
    return Response.json({
      publicAuthHeaderSeen: request.headers.has("x-go-edge-token"),
      publicURLHeaderSeen: request.headers.has("x-go-edge-url"),
      tenants: {
        a: { first: aFirst, second: aSecond },
        b: { first: bFirst, second: bSecond },
      },
    });
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, { status: 500 });
  }
});
