const workerRetiredRetries = { attempted: 0, recovered: 0, failed: 0 };

// Admission normally consumes no body bytes. Bound the exceptional in-flight
// prefix and the aggregate retained data so a retirement race cannot create
// unbounded main-worker memory growth.
const retiredReplayPrefixLimit = 8 * 1024 * 1024;
const retiredReplayAggregateLimit = 16 * 1024 * 1024;
let retiredReplayReservedBytes = 0;
let retiredReplayActiveBodies = 0;
let retiredReplayPeakReservedBytes = 0;
let retiredReplayRecordedBytesTotal = 0;
let retiredReplayPrefixLimitRejects = 0;
let retiredReplayAggregateLimitRejects = 0;

function reserveRetiredReplayBytes(size: number) {
  if (retiredReplayReservedBytes + size > retiredReplayAggregateLimit) {
    // The stream may stop delivering a final partial chunk as soon as the
    // admission race is observed. Preserve the attempted aggregate ceiling in
    // the high-water metric without claiming those bytes were retained.
    retiredReplayPeakReservedBytes = Math.max(
      retiredReplayPeakReservedBytes,
      retiredReplayAggregateLimit,
    );
    retiredReplayAggregateLimitRejects++;
    return false;
  }
  retiredReplayReservedBytes += size;
  retiredReplayPeakReservedBytes = Math.max(
    retiredReplayPeakReservedBytes,
    retiredReplayReservedBytes,
  );
  return true;
}

function retiredReplayState() {
  return {
    reservedBytes: retiredReplayReservedBytes,
    activeReplayBodies: retiredReplayActiveBodies,
    peakReservedBytes: retiredReplayPeakReservedBytes,
    recordedBytesTotal: retiredReplayRecordedBytesTotal,
    prefixLimitRejects: retiredReplayPrefixLimitRejects,
    aggregateLimitRejects: retiredReplayAggregateLimitRejects,
    perRequestLimitBytes: retiredReplayPrefixLimit,
    aggregateLimitBytes: retiredReplayAggregateLimit,
  };
}

function prepareWorkerRequest(request: Request) {
  if (request.body === null) {
    return {
      first: request,
      retry: async (signal: AbortSignal) => {
        signal.throwIfAborted();
        return request;
      },
      dispose: async () => {},
    };
  }

  // A native worker.fetch() locks the request body before it reports an
  // admission-time WorkerAlreadyRetired error.  A Request.clone() tee also
  // deadlocks that native error path.  Proxy the first body while recording
  // only the prefix that was actually consumed; an admission failure normally
  // consumes zero bytes, so the retry continues streaming from the original
  // reader without buffering the full upload.
  const source = request.body.getReader();
  const recorded: Uint8Array[] = [];
  let recordedBytes = 0;
  let replayable = true;
  let sourceDone = false;
  let firstCancelled = false;
  let pendingPull: Promise<void> | null = null;
  let disposed = false;

  const releaseRecorded = () => {
    retiredReplayReservedBytes -= recordedBytes;
    if (retiredReplayReservedBytes < 0) retiredReplayReservedBytes = 0;
    recordedBytes = 0;
    recorded.length = 0;
  };

  const requestWithBody = (body: ReadableStream<Uint8Array>) => {
    const derived = new Request(request.url, {
      method: request.method,
      headers: new Headers(request.headers),
      body,
      signal: request.signal,
    });
    EdgeRuntime.applySupabaseTag(request, derived);
    return derived;
  };

  const firstBody = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (disposed) {
        controller.close();
        return;
      }
      const operation = (async () => {
        const next = await source.read();
        if (next.done) {
          sourceDone = true;
          if (!firstCancelled) controller.close();
          return;
        }
        if (replayable && recordedBytes + next.value.byteLength <= retiredReplayPrefixLimit) {
          if (reserveRetiredReplayBytes(next.value.byteLength)) {
            recorded.push(next.value.slice());
            recordedBytes += next.value.byteLength;
            retiredReplayRecordedBytesTotal += next.value.byteLength;
          } else {
            // The per-request prefix still fits; only the shared aggregate
            // budget rejected this body. Do not misclassify it as a prefix
            // overflow in the diagnostic counters.
            replayable = false;
            releaseRecorded();
          }
        } else if (replayable) {
          retiredReplayPrefixLimitRejects++;
          replayable = false;
          releaseRecorded();
        }
        if (!firstCancelled) controller.enqueue(next.value);
      })();
      pendingPull = operation;
      return operation.finally(() => {
        if (pendingPull === operation) pendingPull = null;
      });
    },
    cancel() {
      // Keep the inbound reader available until worker.fetch() tells us
      // whether the cancellation was the retryable admission race.
      firstCancelled = true;
    },
  });

  let first: Request;
  try {
    first = requestWithBody(firstBody);
  } catch (error) {
    void source.cancel(error).catch(() => {}).finally(() => {
      try { source.releaseLock(); } catch { /* cancellation may still be settling */ }
    });
    throw error;
  }
  retiredReplayActiveBodies++;

  const dispose = async (reason?: unknown) => {
    if (disposed) return;
    disposed = true;
    firstCancelled = true;
    try {
      if (!sourceDone) await source.cancel(reason);
    } catch {
      // The transport may already have closed the body resource.
    }
    if (pendingPull !== null) {
      try { await pendingPull; } catch { /* cancellation settles this pull */ }
    }
    releaseRecorded();
    retiredReplayActiveBodies--;
    if (retiredReplayActiveBodies < 0) retiredReplayActiveBodies = 0;
    try { source.releaseLock(); } catch { /* an internal pipe may still own it */ }
  };

  return {
    first,
    retry: async (signal: AbortSignal) => {
      signal.throwIfAborted();
      if (pendingPull !== null) {
        const currentPull = pendingPull;
        let abortListener: (() => void) | undefined;
        const aborted = new Promise<never>((_, reject) => {
          abortListener = () => reject(signal.reason);
          signal.addEventListener("abort", abortListener, { once: true });
        });
        try {
          await Promise.race([currentPull, aborted]);
        } catch (error) {
          await dispose(error);
          throw error;
        } finally {
          if (abortListener) signal.removeEventListener("abort", abortListener);
        }
      }
      signal.throwIfAborted();
      if (!replayable || disposed) return null;
      let index = 0;
      const retryBody = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (index < recorded.length) {
            controller.enqueue(recorded[index++].slice());
            return;
          }
          if (sourceDone) {
            controller.close();
            return;
          }
          const next = await source.read();
          if (next.done) {
            sourceDone = true;
            controller.close();
          } else {
            controller.enqueue(next.value);
          }
        },
        cancel(reason) {
          return dispose(reason);
        },
      });
      return requestWithBody(retryBody);
    },
    dispose,
  };
}

async function preconsumeWorkerRequest(request: Request, minimumBytes: number) {
  if (request.body === null || minimumBytes <= 0) return request;
  const source = request.body.getReader();
  const prefix: Uint8Array[] = [];
  let consumed = 0;
  while (consumed < minimumBytes) {
    const next = await source.read();
    if (next.done) break;
    prefix.push(next.value);
    consumed += next.value.byteLength;
  }
  let index = 0;
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    try { source.releaseLock(); } catch { /* the stream may still be pulling */ }
  };
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (index < prefix.length) {
        controller.enqueue(prefix[index++]);
        return;
      }
      const next = await source.read();
      if (next.done) {
        controller.close();
        release();
      }
      else controller.enqueue(next.value);
    },
    async cancel(reason) {
      try { await source.cancel(reason); } catch { /* transport may already own/close it */ } finally { release(); }
    },
  });
  const derived = new Request(request.url, {
    method: request.method,
    headers: new Headers(request.headers),
    body,
    signal: request.signal,
  });
  EdgeRuntime.applySupabaseTag(request, derived);
  return derived;
}

async function waitWithSignal(milliseconds: number, signal: AbortSignal) {
  if (milliseconds <= 0) return;
  signal.throwIfAborted();
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", aborted);
      resolve();
    }, milliseconds);
    const aborted = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    signal.addEventListener("abort", aborted, { once: true });
  });
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  if (url.pathname === "/_internal/upstream") return Response.json({ok:true,userAgent:req.headers.get("user-agent")});
  if (url.pathname.startsWith("/_internal/module-source/")) return new Response('export default "remote-module"', {headers:{"content-type":"application/javascript"}});
  if (url.pathname === "/_internal/health") return Response.json({ message: "ok" });
  if (url.pathname === "/_internal/metric") return Response.json(await EdgeRuntime.getRuntimeMetrics());
  if (url.pathname === "/_internal/worker-retries") return Response.json(workerRetiredRetries);
  if (url.pathname === "/_internal/replay-state") return Response.json(retiredReplayState());
  if (url.pathname === "/_internal/ai-cleanup") {const count=await EdgeRuntime.ai.tryCleanupUnusedSession();return Response.json({value:Number(count),type:typeof count});}
  if (url.pathname === "/_internal/cleanup") {
    if (req.method !== "GET") {
      return Response.json(
        { message: "cleanup requires GET" },
        { status: 405, headers: { allow: "GET" } },
      );
    }
    const timeoutValues = url.searchParams.getAll("timeout");
    const queryKeys = [...url.searchParams.keys()];
    if (
      timeoutValues.length > 1
      || queryKeys.some((key) => key !== "timeout")
      || (
        timeoutValues.length === 1
        && !/^(?:0|[1-9][0-9]{0,4})$/.test(timeoutValues[0])
      )
    ) {
      return Response.json({ message: "invalid cleanup timeout" }, { status: 400 });
    }
    const timeout = timeoutValues.length === 0 ? 0 : Number(timeoutValues[0]);
    if (timeout > 30000) {
      return Response.json({ message: "invalid cleanup timeout" }, { status: 400 });
    }
    return Response.json(await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(timeout));
  }
  if (url.pathname === "/api/generate" || url.pathname === "/v1/chat/completions") {
    const input=await req.json();
    const ollama=url.pathname==="/api/generate";
    const final=ollama?{model:input.model,response:"hello world",done:true}:{model:input.model,choices:[{message:{content:"hello world"},finish_reason:"stop"}]};
    if(!input.stream) return Response.json(final);
    const first=ollama?{response:"hello",done:false}:{choices:[{delta:{content:"hello"},finish_reason:null}]};
    const parts=ollama?[JSON.stringify(first)+"\n",JSON.stringify(final)+"\n"]:["data: "+JSON.stringify(first)+"\n\n","data: "+JSON.stringify(final)+"\n\n"];
    return new Response(new ReadableStream({async start(controller){for(const part of parts){const bytes=new TextEncoder().encode(part);controller.enqueue(bytes.slice(0,5));await new Promise(r=>setTimeout(r,5));controller.enqueue(bytes.slice(5))}controller.close()}}),{headers:{"content-type":ollama?"application/x-ndjson":"text/event-stream"}});
  }
  if(url.pathname.startsWith("/_internal/onnx-model/")){const model=url.pathname.split("/").at(-1);if(!/^[a-z0-9-]+$/.test(model))return new Response("bad model",{status:400});return new Response(await Deno.readFile("/app/functions/onnx/models/"+model+".onnx"));}
  const name = url.pathname.split("/")[1];
  if (!name || !/^[a-z0-9_-]+$/.test(name)) return Response.json({ msg: "missing function name in request" }, { status: 400 });
  try {
    const opts: any = {
      servicePath: `/app/functions/${name}`,
      memoryLimitMb: 150, workerTimeoutMs: 300000,
      cpuTimeSoftLimitMs: 10000, cpuTimeHardLimitMs: 20000,
      envVars: [["ALLOWED_VALUE", "visible"]],
    };
    if (url.searchParams.has("bench")) { opts.cpuTimeSoftLimitMs=0; opts.cpuTimeHardLimitMs=0; opts.workerTimeoutMs=0; }
    if (url.searchParams.has("cold")) await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(0);
    if (url.searchParams.has("force")) opts.forceCreate = true;
    if (url.searchParams.has("wall")) opts.workerTimeoutMs = Number(url.searchParams.get("wall"));
    if (url.searchParams.has("cpu")) { opts.cpuTimeHardLimitMs = Number(url.searchParams.get("cpu")); opts.cpuTimeSoftLimitMs = Math.floor(opts.cpuTimeHardLimitMs / 2); }
    if (name === "outbound") opts.context={projectRef:url.searchParams.get("project")};
    if (name === "configurable-unload") {
      opts.workerTimeoutMs=2000;
      // Test each notification without an unrelated soft CPU retirement race.
      // Native disables CPU supervision only when BOTH limits are zero.
      opts.cpuTimeHardLimitMs=url.searchParams.get("mode")==="cpu"?1000:0;
      opts.cpuTimeSoftLimitMs=opts.cpuTimeHardLimitMs;
    }
    if (name === "env-reserved") opts.envVars.push(["TMPDIR","/go-edge-environment-canary/nonexistent"],["DENO_V8_FLAGS","--go-edge-invalid-v8-canary"],["LD_PRELOAD","/go-edge-environment-canary/nonexistent.so"]);
    if (name === "npm-assets" && url.searchParams.has("handles")) opts.maybeEntrypoint="file:///app/functions/npm-assets/handles.ts";
    if (url.searchParams.has("denyenv")) opts.permissions={allow_env:[],deny_env:["ALLOWED_VALUE"]};
    if (name === "runtime-contract") opts.context={exposeRequestTraceId:true,useReadSyncFileAPI:url.searchParams.has("readsync"),shouldBootstrapMockFnThrowError:url.searchParams.has("mockthrow")};
    if (name === "filesystem" && url.searchParams.has("nodeprobe")) opts.maybeEntrypoint="file:///app/functions/filesystem/node-probe.ts";
    if (name === "filesystem" && url.searchParams.has("fetchprobe")) opts.maybeEntrypoint="file:///app/functions/filesystem/fetch-probe.ts";
    if (name === "filesystem") {opts.staticPatterns=["/app/functions/filesystem/*.txt"];if(url.searchParams.has("quota")) opts.tmpFsConfig={quota:Number(url.searchParams.get("quota"))};}
    if (name === "onnx") opts.staticPatterns=["/app/functions/onnx/models/*.onnx"];
    if (name === "s3fs") {
      opts.s3FsConfig={endpointUrl:"http://s3:9000",region:"us-east-1",forcePathStyle:true,credentials:{accessKeyId:"edge-parity-test",secretAccessKey:"edge-parity-local-only-password"}};
      opts.envVars.push(["S3_BUCKET",Deno.env.get("S3FS_TEST_BUCKET")]);
    }
    if (name === "inline-import-map") {
      const servicePath = "/app/functions/inline-import-map-user";
      const map = encodeURIComponent(JSON.stringify({ imports: { "alias-from-inline-map": "./dep.ts" } }));
      opts.servicePath = servicePath;
      opts.context = { importMapPath: `data:${map}?${encodeURIComponent(servicePath)}` };
    }
    if (name === "ai") opts.envVars.push(["AI_INFERENCE_API_HOST","http://127.0.0.1:9000"]);
    if (name === "rate-limit") opts.traceRateLimitOptions={key:url.searchParams.get("key")??"test-default",rules:[{matches:"/_internal/upstream",ttl:2,budget:{local:2,global:2}}]};
    if (name === "inline") opts.maybeModuleCode = 'Deno.serve(() => new Response("inline-ok"));';
    const controller = new AbortController();
    const isWebSocket = req.headers.get("upgrade")?.toLowerCase() === "websocket";
    const abortFromRequest = () => controller.abort(req.signal.reason);
    // Deno marks the HTTP request signal aborted when upgradeWebSocket takes
    // ownership. WebSocket disconnect propagation is handled by the paired
    // socket close handlers, so linking that signal would close a fresh tunnel.
    if (!isWebSocket) {
      if (req.signal.aborted) abortFromRequest();
      else req.signal.addEventListener("abort", abortFromRequest, { once: true });
    }
    let timer;
    if (url.searchParams.has("abort")) timer = setTimeout(
      () => controller.abort(new DOMException("request aborted by main-service timeout", "AbortError")),
      Number(url.searchParams.get("abort")),
    );
    const replay = prepareWorkerRequest(req);
    const fetchOnce = async (attempt: number, workerRequest: Request) => {
      const worker = await EdgeRuntime.userWorkers.create(opts);
      if (attempt === 0 && url.searchParams.has("preconsume")) {
        const requested = Number(url.searchParams.get("preconsume"));
        const bytes = Number.isFinite(requested)
          ? Math.min(retiredReplayPrefixLimit + 1, Math.max(0, Math.floor(requested)))
          : 0;
        workerRequest = await preconsumeWorkerRequest(workerRequest, bytes);
      }
      if (attempt === 0 && url.searchParams.has("retirehold")) {
        const requested = Number(url.searchParams.get("retirehold"));
        const milliseconds = Number.isFinite(requested)
          ? Math.min(5000, Math.max(0, Math.floor(requested)))
          : 0;
        await waitWithSignal(milliseconds, controller.signal);
      }
      const retire = url.searchParams.get("retire");
      // Deterministic fixture-only admission error used to hold several body
      // recorders at the aggregate budget without racing global worker cleanup.
      if (retire === "fixture-once" && attempt === 0) {
        throw new Deno.errors.WorkerAlreadyRetired(
          "fixture admission rejected because the worker has already retired",
        );
      }
      if (retire === "always" || (retire === "once" && attempt === 0)) {
        await EdgeRuntime.userWorkers.tryCleanupIdleWorkers(1000, true);
      }
      return await worker.fetch(workerRequest, { signal: controller.signal });
    };
    try {
      try {
        const response = await fetchOnce(0, replay.first);
        await replay.dispose();
        return response;
      } catch (error) {
        if (
          !(error instanceof Deno.errors.WorkerAlreadyRetired)
          || isWebSocket
        ) {
          await replay.dispose(error);
          throw error;
        }
        workerRetiredRetries.attempted++;
        try {
          const retryRequest = await replay.retry(controller.signal);
          if (retryRequest === null) throw error;
          const response = await fetchOnce(1, retryRequest);
          workerRetiredRetries.recovered++;
          return response;
        } catch (retryError) {
          workerRetiredRetries.failed++;
          throw retryError;
        } finally {
          await replay.dispose();
        }
      }
    } finally {
      clearTimeout(timer);
      if (!isWebSocket) req.signal.removeEventListener("abort", abortFromRequest);
    }
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, { status: error.name === "WorkerRequestIdleTimeout" ? 504 : 500 });
  }
});
