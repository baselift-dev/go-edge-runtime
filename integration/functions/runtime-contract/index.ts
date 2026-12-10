const initialized: Record<string, unknown> = {};
for (
  const [name, args] of Object.entries({
    writeTextFileSync: ["/tmp/init.txt", "init"],
    readTextFileSync: ["/tmp/init.txt"],
    openSync: ["/tmp/init.txt"],
  })
) {
  try {
    const result = Deno[name](...args);
    initialized[name] = result ?? "ok";
    result?.close?.();
  } catch (error) {
    initialized[name] = { name: error.name, message: error.message };
  }
}
Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const op = url.pathname.split("/")[2];
  if (op === "permissions") {
    const result = {};
    for (
      const name of [
        "read",
        "write",
        "net",
        "env",
        "sys",
        "run",
        "ffi",
        "hrtime",
      ]
    ) {
      const status = await Deno.permissions.query({ name });
      const revoked = await Deno.permissions.revoke({ name });
      const requested = await Deno.permissions.request({ name });
      result[name] = {
        state: status.state,
        same: status === revoked && status === requested,
        instance: status instanceof Deno.PermissionStatus,
      };
    }
    let changes = 0;
    const status = await Deno.permissions.query({ name: "env" });
    status.onchange = () => changes++;
    status.addEventListener("change", () => changes++);
    status.dispatchEvent(new Event("change"));
    result.events = changes;
    for (
      const [name, fn] of Object.entries({
        invalid: () => Deno.permissions.querySync({ name: "invalid" }),
        construct: () => new Deno.PermissionStatus(),
        permissions: () => new Deno.Permissions(),
      })
    ) {
      try {
        fn();
        result[name] = "ok";
      } catch (e) {
        result[name] = { name: e.name, message: e.message };
      }
    }
    const descriptor = { name: "read", path: new URL("file:///tmp/a%20b") };
    Deno.permissions.querySync(descriptor);
    result.path = descriptor.path;
    result.envValue = await (async () => {
      try {
        return Deno.env.get("ALLOWED_VALUE");
      } catch (e) {
        return e.name;
      }
    })();
    return Response.json(result);
  }
  if (op === "init") return Response.json(initialized);
  if (op === "identity") {
    return Response.json({
      args: Deno.args,
      version: Deno.version,
      mainModuleMatches: Deno.mainModule === import.meta.url,
      supabase: globalThis.SUPABASE_VERSION,
      deno: globalThis.DENO_VERSION,
      pid: Deno.pid ?? null,
      execPath: Deno.execPath(),
      worker: typeof Worker,
      hardwareConcurrency: navigator.hardwareConcurrency,
      language: navigator.language,
      languages: navigator.languages,
      userAgent: navigator.userAgent,
    });
  }
  if (op === "os") {
    return Response.json({
      uid: Deno.uid(),
      gid: Deno.gid(),
      hostname: Deno.hostname(),
      loadavg: Deno.loadavg(),
      release: Deno.osRelease(),
      console: Deno.consoleSize(),
      memory: Deno.systemMemoryInfo(),
      network: Deno.networkInterfaces(),
      rss: Deno.memoryUsage().rss,
    });
  }
  if (op === "shared") {
    let error;
    try {
      new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true });
    } catch (e) {
      error = { name: e.name, message: e.message };
    }
    return Response.json({
      sameBuffer: SharedArrayBuffer === ArrayBuffer,
      error,
      ordinary: new WebAssembly.Memory({ initial: 1 }).buffer.byteLength,
    });
  }
  if (op === "sync") {
    const result = {};
    for (
      const [name, args] of Object.entries({
        readTextFileSync: ["/tmp/init.txt"],
        statSync: ["/tmp/init.txt"],
        openSync: ["/tmp/init.txt"],
        rename: ["/tmp/init.txt", "/tmp/renamed.txt"],
        chmod: ["/tmp/init.txt", 0o600],
        exit: [0],
        kill: [0, "SIGTERM"],
        addSignalListener: ["SIGTERM", () => {}],
      })
    ) {
      try {
        const value = await Deno[name](...args);
        result[name] = value ?? "ok";
        value?.close?.();
      } catch (error) {
        result[name] = { name: error.name, message: error.message };
      }
    }
    return Response.json(result);
  }
  if (op === "trace") {
    await new Promise((r) => setTimeout(r, 10));
    return Response.json({ trace: globalThis.getRequestTraceId?.() ?? null });
  }
  if (op === "beforeunload") {
    return new Promise((resolve) =>
      addEventListener(
        "beforeunload",
        (event) =>
          resolve(
            Response.json({
              reason: event.detail?.reason ?? null,
              cancelable: event.cancelable,
            }),
          ),
        { once: true },
      )
    );
  }
  return new Response("unknown", { status: 404 });
});
