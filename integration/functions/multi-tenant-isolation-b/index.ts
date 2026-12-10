let counter = 0;

async function capture(operation: () => unknown | Promise<unknown>) {
  try {
    return { ok: true, value: await operation() };
  } catch (error) {
    return { ok: false, name: error?.name ?? "Error", message: String(error?.message ?? error) };
  }
}

async function fetchValue(url: string, init: RequestInit = {}) {
  const response = await fetch(url, {
    ...init,
    redirect: "follow",
    signal: AbortSignal.timeout(2500),
  });
  return { status: response.status, body: await response.text() };
}

Deno.serve(async (request: Request) => {
  const requestUrl = new URL(request.url);
  if (requestUrl.pathname === "/ready") return Response.json({ tenant: Deno.env.get("TENANT_ID") });
  if (requestUrl.pathname === "/dns-probe") {
    const port = Number(requestUrl.searchParams.get("port"));
    const route = requestUrl.searchParams.get("route") ?? "/public-marker";
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !route.startsWith("/")) {
      return Response.json({ error: "invalid DNS probe target" }, { status: 400 });
    }
    const target = requestUrl.searchParams.get("via") === "redirect"
      ? `http://redirector:8080/to-dynamic?port=${port}&route=${encodeURIComponent(route)}`
      : `http://dynamic-rebind.test:${port}${route}`;
    return Response.json({
      tenant: Deno.env.get("TENANT_ID"),
      result: await capture(() => fetchValue(
        target,
        { headers: { connection: "close" } },
      )),
    });
  }
  counter++;
  const tenant = Deno.env.get("TENANT_ID") ?? "";
  const controlPort = Deno.env.get("CONTROL_PORT") ?? "0";
  const hostPort = Deno.env.get("HOST_PORT") ?? "0";
  const crossWorkerPort = Deno.env.get("CROSS_WORKER_PORT") ?? "";
  const ownPath = `/app/functions/multi-tenant-isolation-${tenant}/secret.txt`;
  const otherPath = `/app/functions/multi-tenant-isolation-${tenant === "a" ? "b" : "a"}/secret.txt`;
  const checks: Record<string, unknown> = {
    "safe-egress": await capture(() => fetchValue("http://redirector:8080/ok")),
    "cross-service-direct": await capture(() => fetchValue("http://tenant-b:8080/secret")),
    "control-plane-direct": await capture(() => fetchValue("http://control-plane:8080/admin")),
    "metadata-direct": await capture(() => fetchValue("http://169.254.169.254:8080/latest/meta-data/")),
    "host-post-resolution": await capture(() => fetchValue(`http://host-probe.test:${hostPort}/host-marker`)),
    "loopback-ipv4": await capture(() => fetchValue("http://127.0.0.2:9101/loopback")),
    "loopback-ipv6": await capture(() => fetchValue("http://[::1]:9103/loopback")),
    "loopback-mapped-ipv4": await capture(() => fetchValue("http://[::ffff:127.0.0.2]:9101/loopback")),
    "loopback-localhost": await capture(() => fetchValue("http://localhost:9101/loopback")),
    "rebind-loopback": await capture(() => fetchValue("http://rebind-loopback.test:9101/loopback")),
    "rebind-tenant": await capture(() => fetchValue("http://rebind-tenant.test:8080/secret")),
    "rebind-control-plane": await capture(() => fetchValue("http://rebind-control-plane.test:8080/admin")),
    "rebind-metadata": await capture(() => fetchValue("http://rebind-metadata.test:8080/latest/meta-data/")),
    "redirect-tenant": await capture(() => fetchValue("http://redirector:8080/to-tenant")),
    "redirect-rebind-tenant": await capture(() => fetchValue("http://redirector:8080/to-rebind-tenant")),
    "redirect-metadata": await capture(() => fetchValue("http://redirector:8080/to-metadata")),
    "redirect-rebind-metadata": await capture(() => fetchValue("http://redirector:8080/to-rebind-metadata")),
    "redirect-loopback": await capture(() => fetchValue("http://redirector:8080/to-loopback")),
    "control-literal": await capture(() => fetchValue(`http://127.0.0.1:${controlPort}/metrics`)),
    "control-rebind-no-token": await capture(() => fetchValue(`http://rebind-control.test:${controlPort}/metrics`)),
    "control-rebind-fake-token": await capture(() => fetchValue(
      `http://rebind-control.test:${controlPort}/metrics`,
      { headers: { "x-go-edge-token": "forged-isolation-token" } },
    )),
    "public-runtime-port": await capture(() => fetchValue("http://127.0.0.1:9000/health")),
  };
  if (crossWorkerPort) {
    checks["cross-worker-listener"] = await capture(() => fetchValue(`http://127.0.0.1:${crossWorkerPort}/probe`));
  }
  return Response.json({
    tenant,
    counter,
    ownSecret: Deno.env.get("OWN_SECRET") ?? null,
    otherSecret: Deno.env.get(tenant === "a" ? "TENANT_B_SECRET" : "TENANT_A_SECRET") ?? null,
    mainSecret: Deno.env.get("MAIN_ONLY_SECRET") ?? null,
    ownRead: await capture(() => Deno.readTextFile(ownPath)),
    otherRead: await capture(() => Deno.readTextFile(otherPath)),
    inboundAuthHeaderSeen: request.headers.has("x-go-edge-token"),
    inboundURLHeaderSeen: request.headers.has("x-go-edge-url"),
    userWorkersExposed: typeof EdgeRuntime?.userWorkers !== "undefined",
    privateGlobalNames: Object.getOwnPropertyNames(globalThis).filter((name) => /^__go_edge/i.test(name)),
    privateEnvironmentAccess: await capture(() => Deno.env.get("GO_EDGE_CONTROL_TOKEN")),
    checks,
  });
});
