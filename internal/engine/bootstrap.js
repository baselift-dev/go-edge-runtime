// Deno is the language engine only. Go owns HTTP ingress, worker scheduling,
// process lifetime, control RPC and supervision. No Supabase runtime is invoked.
import { getHeapStatistics } from "node:v8";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { AsyncLocalStorage } from "node:async_hooks";
import { installONNX } from "./onnx.js";
import { installAI } from "./ai.js";
import { installFileSystem } from "./filesystem.js";
import { installPackageFileSystem } from "./package-filesystem.js";
import { createFileFetch } from "./file-fetch.js";
import { installNodeFS } from "./node-fs.js";
import { installPermissions } from "./permissions.js";
import { createS3Transport } from "./s3-transport.js";
import { createFramedTransport } from "./framed-transport.js";
import { installS3FileSystem } from "./s3-filesystem.js";
import { initialize as initializeTelemetry, builtinTracer, enterSpan, TRACING_ENABLED, METRICS_ENABLED } from "./telemetry.ts";
import { instrumentRequest, instrumentFetch, instrumentCreate } from "./telemetry-http.js";
import { initializeBackgroundTasks } from "./background.js";
import { readyWorkerOptions, serializeWorkerOptions } from "./worker-options.js";
import { initializeLegacyNetwork } from "./legacy-network.js";
import { installLoopbackGuard } from "./node-loopback.js";

// Trusted adapters capture their engine primitives during module evaluation.
// Match native Deno: user code must not recover raw engine capabilities by
// either the public key or enumeration of the internal symbol.
const engineInternalSymbol = Deno.internal;
if (typeof engineInternalSymbol === "symbol") delete Deno[engineInternalSymbol];
delete Deno.internal;
// Supabase Edge Runtime deliberately does not expose the general filesystem
// watcher API. The stock Deno engine includes it, so remove both public names
// before importing user code; node:fs.watch keeps its own native/polyfill
// surface and is handled separately by the Node compatibility layer.
delete Deno.watchFs;
delete Deno.FsWatcher;

const decoder = new TextDecoder();
const encoder = new TextEncoder();
// The user module may replace any public builtin. Capture the small set used
// while handling private credentials/raw requests before importing user code.
const uncurry = (fn) => Function.prototype.call.bind(fn);
const stringify = JSON.stringify;
const parseJSON = JSON.parse;
const nativeCall = uncurry(Function.prototype.call);
const nativeApply = Reflect.apply;
const encode = uncurry(TextEncoder.prototype.encode);
const stringStartsWith = uncurry(String.prototype.startsWith);
const stringEndsWith = uncurry(String.prototype.endsWith);
const NativeHeaders = Headers;
const NativeRequest = Request;
const NativeResponse = Response;
const NativeURL = URL;
const NativeWebSocket = globalThis.WebSocket;
const headerGet = uncurry(Headers.prototype.get);
const headerAppend = uncurry(Headers.prototype.append);
const headerEntries = uncurry(Headers.prototype.entries);
const headerNext = uncurry(Object.getPrototypeOf(new Headers().entries()).next);
const weakGet = uncurry(WeakMap.prototype.get);
const weakSet = uncurry(WeakMap.prototype.set);
const nativeSetTimeout = setTimeout;
const engineBeginRuntimeInit = globalThis.__go_edge_begin_runtime_init;
const engineIsRuntimeInit = globalThis.__go_edge_is_runtime_init;
delete globalThis.__go_edge_begin_runtime_init;
delete globalThis.__go_edge_is_runtime_init;
const rawGet = Object.fromEntries(
  ["headers", "url", "method", "body", "signal"].map((name) => [
    name,
    uncurry(Object.getOwnPropertyDescriptor(Request.prototype, name).get),
  ]),
);
const chunks = [];
for await (const chunk of Deno.stdin.readable) chunks.push(chunk);
const config = JSON.parse(chunks.map((b) => decoder.decode(b)).join(""));
if (config.compiledPaths) {
  // Deno's standalone loader relocates the captured graph into a private
  // virtual root. Resolve runtime-owned paths before exposing any user API.
  const actual = new URL(import.meta.url).pathname;
  const marker = "/deno-compile-edge-worker/";
  const at = actual.indexOf(marker);
  if (at < 0) throw new Error("Invalid compiled module root");
  const prefix = actual.slice(0, at + marker.length - 1);
  config.entrypoint = new URL(config.compiledPaths.entrypoint, import.meta.url).href;
  config.runtimeEntrypoint = new URL(config.compiledPaths.runtimeEntrypoint, import.meta.url).href;
  config.servicePath = decodeURIComponent(new URL(config.compiledPaths.servicePath, import.meta.url).pathname);
  config.bundleRoot = prefix;
  config.npmRoots = [prefix + "/.deno_compile_node_modules", ...config.npmRoots,
    ...config.compiledNPM.map((path) => decodeURIComponent(new URL(path, import.meta.url).pathname))];
  const assets = { ...config.staticFiles };
  for (const [path, physical] of Object.entries(config.compiledAssets)) assets[decodeURIComponent(new URL(path, import.meta.url).pathname)] = physical;
  config.staticFiles = assets;
}
const publishBackground = config.resourceMeter ? globalThis.__go_edge_set_background : undefined;
if (config.resourceMeter && typeof publishBackground !== "function") throw new Error("Missing private engine background counter");
delete globalThis.__go_edge_set_background;
const installResourceHandler = config.resourceMeter ? globalThis.__go_edge_set_resource_handler : undefined;
if (config.resourceMeter && typeof installResourceHandler !== "function") throw new Error("Missing private engine control handler");
delete globalThis.__go_edge_set_resource_handler;
const s3Transport = createS3Transport(config);
installPermissions();
const native = {
  serve: Deno.serve,
  listen: Deno.listen,
  serveHttp: Deno.serveHttp,
  upgradeWebSocket: Deno.upgradeWebSocket,
  connect: Deno.connect,
  connectTls: Deno.connectTls,
  env: Deno.env,
  fetch: globalThis.fetch,
  webSocket: NativeWebSocket,
  exit: Deno.exit,
  addSignalListener: Deno.addSignalListener,
  memoryUsage: Deno.memoryUsage,
  systemMemoryInfo: Deno.systemMemoryInfo,
  writeSync: Deno.stdout.writeSync.bind(Deno.stdout),
};
const installedFrameOps = globalThis.__go_edge_frame_ops;
delete globalThis.__go_edge_frame_ops;
// The patched engine can replace a served request's URL and header list in
// place and build a relayed response from validated parts. Stock Deno lacks
// these; the handlers then build equivalent Request and Response objects.
const installedServeOps = globalThis.__go_edge_serve_ops;
delete globalThis.__go_edge_serve_ops;
const serveOps = installedServeOps && typeof installedServeOps.headerList === "function" &&
    typeof installedServeOps.rewrite === "function" &&
    typeof installedServeOps.response === "function"
  ? installedServeOps
  : null;
const nativeFrameOps = config.framedTransport && config.frameURL && config.controlToken &&
    installedFrameOps && typeof installedFrameOps.connect === "function" &&
    typeof installedFrameOps.start === "function" &&
    typeof installedFrameOps.read === "function" &&
    (!config.frameURL.startsWith("unix:") || typeof installedFrameOps.connectUnix === "function")
  ? installedFrameOps
  : null;
const framedTransport = config.framedTransport && config.frameURL && config.controlToken
  ? createFramedTransport(config.frameURL, native, config.controlToken, 16, nativeFrameOps,
    serveOps?.response ?? null)
  : null;
// Control RPCs get their own connections: a create() waiting for a pooled
// worker must never hold a slot that the worker's own fetch needs. Calls that
// find every slot busy, or whose body is too large to send inline, use HTTP.
// Slots connect on first use, so the pool grows only to the main service's
// peak number of concurrent create() calls.
const controlTransport = config.kind === "main" && framedTransport && nativeFrameOps
  ? createFramedTransport(config.frameURL, native, config.controlToken, 32, nativeFrameOps)
  : null;
const controlFrameWorker = "_control";
const controlInlineLimit = 64 << 10;
// Must match serveFramedControl in internal/runtime/framed.go. A comparison,
// not a Set, because user code may replace Set.prototype.has.
const framedControlPath = (path) =>
  path === "/workers" || path === "/cleanup" || path === "/metrics" || path === "/memory";

// Supabase workers do not share the host's loopback namespace. Go user
// workers do, because the private control RPC is a local TCP listener. Keep
// that implementation detail out of application networking: private engine
// calls use native.fetch/native.connect references captured above, while
// public fetch, Deno.connect and node:http/node:https/net reject loopback targets.
function loopbackHost(value) {
  const host = String(value ?? "").toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1" || host === "0.0.0.0") return true;
  // Treat the entire IPv4 loopback range, including IPv4-mapped IPv6
  // spellings, as private. The Go control listener can bind anywhere in
  // 127/8, so checking only 127.0.0.1 would leave an alternate local target.
  if (/^127(?:\.\d{1,3}){3}$/.test(host)) return true;
  const mapped = host.startsWith("::ffff:") ? host.slice("::ffff:".length) : "";
  return mapped !== "" && /^127(?:\.\d{1,3}){3}$/.test(mapped);
}
function rejectUserLoopback(host, port) {
  if (config.kind !== "user" || !loopbackHost(host)) return;
  const numericPort = Number(port);
  if (Array.isArray(config.loopbackPorts) && config.loopbackPorts.some((value) => Number(value) === numericPort)) return;
  const label = port === undefined ? String(host) : `${host}:${port}`;
  const ErrorType = runtimeInitializationActive()
    ? Deno.errors.PermissionDenied
    : Deno.errors.NotCapable;
  throw new ErrorType(`Loopback network access is not allowed: ${label}`);
}
function rejectURLLoopback(raw) {
  if (config.kind !== "user") return;
  let parsed;
  try { parsed = new NativeURL(raw); } catch (_) { return; }
  if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "ws:" || parsed.protocol === "wss:") {
    rejectUserLoopback(parsed.hostname, parsed.port || (parsed.protocol === "https:" ? "443" : "80"));
  }
}
if (config.kind === "user") {
  const publicConnect = Deno.connect;
  const publicConnectTls = Deno.connectTls;
  Deno.connect = (options) => {
    try {
      rejectUserLoopback(options?.hostname, options?.port);
    } catch (error) {
      return Promise.reject(error);
    }
    return publicConnect(options);
  };
  Deno.connectTls = (options) => {
    try {
      rejectUserLoopback(options?.hostname, options?.port);
    } catch (error) {
      return Promise.reject(error);
    }
    return publicConnectTls(options);
  };
  const nodeConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    const first = args[0];
    if (first && typeof first === "object") {
      rejectUserLoopback(first.host ?? first.hostname, first.port);
    } else if (typeof first === "number") {
      rejectUserLoopback(args[1], first);
    } else if (typeof first === "string") {
      rejectURLLoopback(first);
    }
    return nodeConnect.apply(this, args);
  };
  const nodeCreateConnection = net.createConnection;
  const nodeConnectAlias = net.connect;
  const checkNodeConnection = (options, args = []) => {
    if (typeof options === "string") rejectURLLoopback(options);
    else if (typeof options === "number") rejectUserLoopback(args[0], options);
    else if (options && typeof options === "object") {
      rejectUserLoopback(options.host ?? options.hostname, options.port);
    }
  };
  net.createConnection = function (options, ...args) {
    checkNodeConnection(options);
    return nodeCreateConnection.call(this, options, ...args);
  };
  net.connect = function (options, ...args) {
    checkNodeConnection(options, args);
    return nodeConnectAlias.call(this, options, ...args);
  };
  const nodeHTTPGet = http.get;
  const nodeHTTPRequest = http.request;
  const checkNodeHTTP = (input) => {
    if (typeof input === "string" || input instanceof NativeURL) rejectURLLoopback(input);
    else if (input && typeof input === "object") rejectUserLoopback(input.host ?? input.hostname, input.port);
  };
  http.request = function (input, ...args) {
    checkNodeHTTP(input);
    return nodeHTTPRequest.call(this, input, ...args);
  };
  http.get = function (input, ...args) {
    checkNodeHTTP(input);
    return nodeHTTPGet.call(this, input, ...args);
  };
  // node:http may resolve the connection factory through the Agent rather
  // than the exported net.createConnection function. Guard that path too so
  // a user module cannot bypass the loopback policy through http.get/request.
  const nodeAgentCreateConnection = http.Agent.prototype.createConnection;
  http.Agent.prototype.createConnection = function (options, ...args) {
    checkNodeConnection(options);
    return nodeAgentCreateConnection.call(this, options, ...args);
  };
  const nodeHTTPSGet = https.get;
  const nodeHTTPSRequest = https.request;
  https.request = function (input, ...args) {
    checkNodeHTTP(input);
    return nodeHTTPSRequest.call(this, input, ...args);
  };
  https.get = function (input, ...args) {
    checkNodeHTTP(input);
    return nodeHTTPSGet.call(this, input, ...args);
  };
  const nodeHTTPSAgentCreateConnection = https.Agent.prototype.createConnection;
  https.Agent.prototype.createConnection = function (options, ...args) {
    checkNodeConnection(options);
    return nodeHTTPSAgentCreateConnection.call(this, options, ...args);
  };
  const nodeTLSConnect = tls.connect;
  tls.connect = function (options, ...args) {
    checkNodeConnection(options, args);
    return nodeTLSConnect.call(this, options, ...args);
  };
  // Deno's WebSocket constructor is a separate networking primitive and does
  // not necessarily pass through global fetch. Keep the private worker bridge
  // on the captured constructor while guarding application-created sockets.
  const guardedWebSocket = function (...args) {
    rejectURLLoopback(args[0]);
    return new NativeWebSocket(...args);
  };
  guardedWebSocket.prototype = NativeWebSocket.prototype;
  Object.setPrototypeOf(guardedWebSocket, NativeWebSocket);
  globalThis.WebSocket = guardedWebSocket;
  // Dynamic node builtin adapters share this private module closure. No
  // control URL, token or raw socket primitive crosses the user global.
  installLoopbackGuard({
    url: rejectURLLoopback,
    connection: checkNodeConnection,
    http: checkNodeHTTP,
  });
}
const emit = (data) =>
  native.writeSync(
    encode(
      encoder,
      stringify({ __proto__: null, ...data, token: config.token }) + "\n",
    ),
  );
const backgroundTasks = initializeBackgroundTasks(config.kind === "user", publishBackground);
const originals = new WeakMap();
const requestContext = new AsyncLocalStorage();
let server;
let stopping = false;
let suppressImplicitUnload = false;
const stopEventImmediately = uncurry(Event.prototype.stopImmediatePropagation);
addEventListener("unload", (event) => {
  if (suppressImplicitUnload) stopEventImmediately(event);
});
let runtimeInitialized = false;
const runtimeInitializationActive = () =>
  !runtimeInitialized &&
  (typeof engineIsRuntimeInit === "function"
    ? engineIsRuntimeInit()
    : true);
const closeRuntimeInitializationOnSettle = async (result) => {
  try {
    return await result;
  } finally {
    runtimeInitialized = true;
  }
};

// WebCrypto work may occasionally settle before V8 returns from
// Module::Evaluate. The engine boundary alone would then leave init-only
// synchronous filesystem access enabled in the user's await continuation.
// Register our reaction before returning a promise to user code so the JS
// latch closes first, while synchronous code between the API call and its
// await still observes the ordinary module-initialization window.
if (config.kind === "user") {
  const subtle = crypto.subtle;
  const prototype = Object.getPrototypeOf(subtle);
  const subtleAsyncMethods = [
    "decrypt",
    "deriveBits",
    "deriveKey",
    "digest",
    "encrypt",
    "exportKey",
    "generateKey",
    "importKey",
    "sign",
    "unwrapKey",
    "verify",
    "wrapKey",
  ];
  const discoveredMethods = Object.getOwnPropertyNames(prototype).filter(
    (name) => name !== "constructor" &&
      typeof Object.getOwnPropertyDescriptor(prototype, name)?.value === "function",
  );
  if (
    discoveredMethods.length !== subtleAsyncMethods.length ||
    discoveredMethods.some((name) => !subtleAsyncMethods.includes(name))
  ) {
    throw new Error("Unexpected WebCrypto method set");
  }
  for (const name of subtleAsyncMethods) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
    if (typeof descriptor?.value !== "function") {
      throw new Error(`Missing WebCrypto method: ${name}`);
    }
    const method = descriptor.value;
    const wrapped = new Proxy(method, {
      apply(target, thisArgument, argumentsList) {
        const active = runtimeInitializationActive();
        const result = nativeApply(target, thisArgument, argumentsList);
        return active ? closeRuntimeInitializationOnSettle(result) : result;
      },
    });
    Object.defineProperty(prototype, name, { ...descriptor, value: wrapped });
  }
}
if (config.kind === "user") {
  let boundaryStarted = false;
  Object.defineProperty(globalThis, "__go_edge_begin_runtime_init", {
    configurable: true,
    enumerable: false,
    value: () => {
      if (boundaryStarted) throw new Error("Runtime initialization boundary already started");
      boundaryStarted = true;
      if (typeof engineBeginRuntimeInit === "function") {
        engineBeginRuntimeInit();
      } else {
        // Stock-engine fallback has no exact V8 evaluation hook. Keep the
        // boundary conservative until the next timer turn.
        nativeSetTimeout(() => { runtimeInitialized = true; }, 0);
      }
    },
  });
}

// node:http ultimately binds through net.Server. Select a private random port
// and preserve the requested HTTP URL when it crosses the Go data plane.
const nodeListen = net.Server.prototype.listen;
const nodeHTTPListen = http.Server.prototype.listen;
function nodeListening(original, args) {
  const cb = typeof args.at(-1) === "function" ? args.pop() : undefined;
  if (cb) this.once("listening", cb);
  this.once("listening", () => {
    const address = this.address();
    if (typeof address === "object") {
      emit({ type: "ready", port: address.port });
    }
  });
  return original.call(this, { port: 0, host: "127.0.0.1" });
}
net.Server.prototype.listen = function (...args) {
  return nodeListening.call(this, nodeListen, args);
};
http.Server.prototype.listen = function (...args) {
  return nodeListening.call(this, nodeHTTPListen, args);
};
const nodeEmit = http.Server.prototype.emit;
http.Server.prototype.emit = function (name, ...args) {
  if (name === "request" || name === "upgrade") {
    const [request, response] = args;
    if (request.headers[authHeader] !== config.token) {
      if (name === "request") {
        response.writeHead(401);
        response.end("Unauthorized");
      } else response.destroy();
      return true;
    }
    if (name === "request" && (request.url === "/_go-edge/idle" || request.url === "/_go-edge/memory") && request.headers[urlHeader] === undefined) {
      response.writeHead(200, {"content-type": "application/json"});
      response.end(request.url === "/_go-edge/idle" ? idleBody() : memoryBody());
      return true;
    }
    runtimeInitialized = true;
    const original = request.headers[urlHeader];
    if (original) {
      const u = new URL(original);
      request.url = u.pathname + u.search;
    }
    delete request.headers[authHeader];
    delete request.headers[urlHeader];
    const connection = request.headers[connectionHeader];
    if (connection !== undefined) {
      request.headers.connection = connection;
      delete request.headers[connectionHeader];
    }
    if (Array.isArray(request.rawHeaders)) {
      request.rawHeaders = request.rawHeaders.flatMap((v, i, all) => {
        if (i % 2 !== 0) return [];
        const name = v.toLowerCase();
        if (name === connectionHeader) return ["Connection", all[i + 1]];
        return name !== authHeader && name !== urlHeader ? [v, all[i + 1]] : [];
      });
    }
  }
  return nodeEmit.call(this, name, ...args);
};

for (
  const [name, level] of Object.entries({
    log: "Info",
    info: "Info",
    warn: "Warning",
    error: "Error",
    debug: "Debug",
  })
) {
  console[name] = (...args) =>
    emit({
      type: "log",
      level,
      message: args.map((v) => typeof v === "string" ? v : Deno.inspect(v))
        .join(" ") + "\n",
    });
}
initializeTelemetry(config.telemetry, emit);

for (
  const name of [
    "InvalidWorkerResponse",
    "InvalidWorkerCreation",
    "WorkerRequestCancelled",
    "WorkerAlreadyRetired",
    "WorkerRequestIdleTimeout",
    "RateLimitError",
  ]
) {
  Deno.errors[name] = class extends Error {
    constructor(message, retryAfterMs) {
      super(message);
      this.name = name;
      if (name === "RateLimitError") this.retryAfterMs = retryAfterMs ?? null;
    }
  };
}

const authHeader = "x-go-edge-token";
const urlHeader = "x-go-edge-url";
// Go moves the client's Connection header here so the pooled worker
// connection stays open; requests expose it again as "connection".
const connectionHeader = "x-go-edge-connection";

// Go queries the current waitUntil set on the worker's event loop before an
// optional idle retirement. Ordinary forwarded requests always carry urlHeader.
// A serving module may intentionally await forever (legacy accept loops or
// Deno.serve().finished). Native cleanup can retire these modules; completion
// of top-level evaluation is not a prerequisite for an idle acknowledgement.
function idleBody() { return stringify({__proto__: null, idle: backgroundTasks.isIdle()}); }
function memoryBody() {
  const stats = getHeapStatistics();
  return stringify({__proto__: null, heap: stats.used_heap_size, external: stats.external_memory});
}
function isIdleQuery(raw) {
  return headerGet(rawGet.headers(raw), urlHeader) === null &&
    stringEndsWith(rawGet.url(raw), "/_go-edge/idle") && rawGet.method(raw) === "GET";
}
function isMemoryQuery(raw) {
  return headerGet(rawGet.headers(raw), urlHeader) === null &&
    stringEndsWith(rawGet.url(raw), "/_go-edge/memory") && rawGet.method(raw) === "GET";
}

async function rpcResult(response) {
  if (!response.ok) {
    const error = await response.json();
    throw new (Deno.errors[error.name] ?? Error)(error.message);
  }
  return response.status === 204 ? undefined : await response.json();
}

async function rpc(path, body, signal, encoded = false) {
  const payload = body === undefined ? null : encode(encoder, encoded ? body : stringify(body));
  if (controlTransport && framedControlPath(path) &&
      (payload === null || payload.byteLength <= controlInlineLimit)) {
    try {
      const reply = await controlTransport.call({
        worker: controlFrameWorker,
        method: payload === null ? "GET" : "POST",
        url: config.controlURL + path,
        body: payload,
        signal,
        noWait: true,
      });
      // The same results as rpcResult(response), from the reply bytes.
      if (reply !== null) {
        if (reply.status < 200 || reply.status > 299) {
          const error = parseJSON(decoder.decode(reply.body));
          throw new (Deno.errors[error.name] ?? Error)(error.message);
        }
        return reply.status === 204 ? undefined : parseJSON(decoder.decode(reply.body));
      }
    } catch (error) {
      if (!error?.beforeSend) throw error;
    }
  }
  const response = await native.fetch(config.controlURL + path, {
    __proto__: null,
    method: body === undefined ? "GET" : "POST",
    headers: {
      __proto__: null,
      [authHeader]: config.controlToken,
      "content-type": "application/json",
    },
    body: payload ?? undefined,
    signal,
  });
  return await rpcResult(response);
}

function originalRequest(raw) {
  const rawHeaders = rawGet.headers(raw);
  const url = headerGet(rawHeaders, urlHeader) || rawGet.url(raw);
  const headers = new NativeHeaders();
  const entries = headerEntries(rawHeaders);
  for (;;) {
    const next = headerNext(entries);
    if (next.done) break;
    const name = next.value[0], value = next.value[1];
    if (name === connectionHeader) {
      headerAppend(headers, "connection", value);
    } else if (name !== authHeader && name !== urlHeader) {
      headerAppend(headers, name, value);
    }
  }
  const req = new NativeRequest(url, {
    __proto__: null,
    method: rawGet.method(raw),
    headers,
    body: rawGet.body(raw),
    signal: rawGet.signal(raw),
  });
  weakSet(originals, req, raw);
  return req;
}

// For a forwarded request, the served request itself with the public URL and
// without the transport headers, or undefined when the engine cannot rewrite
// it or the request carries no public URL. Duplicate fields join as in
// Headers.get.
function rewrittenRequest(raw) {
  if (serveOps === null) return undefined;
  const list = serveOps.headerList(raw);
  const kept = [];
  let token = null, url = null;
  for (let i = 0; i < list.length; i++) {
    const field = list[i], name = field[0];
    if (name === authHeader) token = token === null ? field[1] : token + ", " + field[1];
    else if (name === urlHeader) url = url === null ? field[1] : url + ", " + field[1];
    else if (name === connectionHeader) kept[kept.length] = ["connection", field[1]];
    else kept[kept.length] = field;
  }
  if (url === null) return undefined;
  if (token !== config.token) return null;
  serveOps.rewrite(raw, url, kept);
  // The request is its own upgradable original, also for applySupabaseTag.
  weakSet(originals, raw, raw);
  return raw;
}

function wrappedHandler(handler, onError, handlerInfo = (info) => info) {
  return async (raw, info) => {
    const rewritten = rewrittenRequest(raw);
    if (rewritten === null) return new NativeResponse("Unauthorized", { status: 401 });
    if (rewritten === undefined) {
      if (headerGet(rawGet.headers(raw), authHeader) !== config.token) {
        return new NativeResponse("Unauthorized", { status: 401 });
      }
      if (isIdleQuery(raw)) return new NativeResponse(idleBody());
      if (isMemoryQuery(raw)) return new NativeResponse(memoryBody());
    }
    runtimeInitialized = true;
    try {
      const request = rewritten ?? originalRequest(raw);
      const parts = request.headers.get("traceparent")?.split("-");
      const trace = parts?.length >= 4 && parts[1].length === 32
        ? parts[1]
        : null;
      return await requestContext.run(trace, () => instrumentRequest(request, async () => {
        try { return await handler(request, handlerInfo(info)); }
        catch (error) {
          console.error(error);
          if (onError) return await onError(error);
          // A user-worker WebSocket failure is surfaced by the native public
          // adapter as a gateway error. Preserve that boundary instead of
          // turning the failed upgrade into a generic 500 from the function
          // handler. Ordinary handler errors retain the native 500 response.
          if (request.headers.get("upgrade")?.toLowerCase() === "websocket" &&
              error?.name === "WorkerRequestCancelled") {
            return new NativeResponse("", { status: 502 });
          }
          return new NativeResponse("Internal Server Error", { status: 500 });
        }
      }));
    } catch (error) {
      console.error(error);
      return onError
        ? await onError(error)
        : new Response("Internal Server Error", { status: 500 });
    }
  };
}

function mainHandlerInfo(info) {
  const result = { remoteAddr: { port: 9999, hostname: "0.0.0.0", transport: "tcp" } };
  Object.defineProperty(result, "completed", { get: () => info.completed });
  return result;
}

Deno.serve = (options, handler) => {
  if (typeof options === "function") {
    handler = options;
    options = {};
  } else if (typeof options?.handler === "function") handler = options.handler;
  if (typeof handler !== "function") {
    throw new TypeError("Handler must be a function");
  }
  if (server) throw new Error("Only one HTTP server can be started per worker");
  if (config.listenPath) {
    // The main worker listens on a private Unix socket. Report native's fixed
    // public address instead of the socket path, as native's main worker does.
    server = native.serve({
      ...options,
      path: config.listenPath,
      onListen: () => {
        emit({ type: "ready", path: config.listenPath });
        options?.onListen?.({ hostname: "0.0.0.0", port: 9999 });
      },
    }, wrappedHandler(handler, options?.onError, mainHandlerInfo));
    return server;
  }
  server = native.serve({
    ...options,
    hostname: "127.0.0.1",
    port: 0,
    onListen: (address) => {
      emit({ type: "ready", port: address.port });
      options?.onListen?.(address);
    },
  }, wrappedHandler(handler, options?.onError));
  return server;
};

Deno.upgradeWebSocket = (request, options) => {
  const upgraded = native.upgradeWebSocket(
    weakGet(originals, request) ?? request,
    options,
  );
  // Supabase's runtime publishes the negotiated server protocol on the
  // returned socket during the private HTTP upgrade. Stock Deno 2.1 leaves
  // the server-side [[protocol]] slot empty even though it emits the response
  // header, which is observable by user handlers and by the bridge itself.
  // Deno's response header is populated by the HTTP adapter after the
  // upgrade object is returned in some engine builds. Use the negotiated
  // option as an early value so the open handler observes the same protocol.
  const protocol = upgraded.response.headers.get("sec-websocket-protocol") ||
    (typeof options?.protocol === "string" ? options.protocol : "");
  if (protocol) {
    const apply = () => {
      const symbol = Object.getOwnPropertySymbols(upgraded.socket).find((value) =>
        String(value) === "Symbol([[protocol]])"
      );
      if (symbol) upgraded.socket[symbol] = protocol;
    };
    apply();
    // The stock engine initializes the private slot immediately before it
    // dispatches `open`; applying again there prevents the HTTP upgrade path
    // from resetting the value after this wrapper returns.
    upgraded.socket.addEventListener("open", apply, {once: true});
  }
  return upgraded;
};

// Older std/http servers use listen + serveHttp rather than Deno.serve.
const legacyNetwork = initializeLegacyNetwork(emit);
Deno.listen = legacyNetwork.listen;
Deno.serveHttp = (conn) => {
  const http = native.serveHttp(legacyNetwork.unwrap(conn));
  const originalNext = http.nextRequest, originalClose = http.close;
  const nextRequest = async () => {
    for (;;) {
      const event = await nativeCall(originalNext,http);
      if (!event) return event;
      const respond = event.respondWith;
      if (headerGet(rawGet.headers(event.request), authHeader) !== config.token) {
        await nativeCall(respond,event,new NativeResponse("Unauthorized",{status:401}));
        continue;
      }
      if (isIdleQuery(event.request)) {
        await nativeCall(respond,event,new NativeResponse(idleBody()));
        continue;
      }
      if (isMemoryQuery(event.request)) {
        await nativeCall(respond,event,new NativeResponse(memoryBody()));
        continue;
      }
      runtimeInitialized = true;
      return {
        request: originalRequest(event.request),
        respondWith: value => nativeCall(respond,event,value),
      };
    }
  };
  return legacyNetwork.wrapHTTP(nextRequest,()=>nativeCall(originalClose,http));
};

async function proxyWebSocket(worker, request, signal) {
  signal?.throwIfAborted();
  const url = new URL(config.controlURL + "/workers/" + worker.key);
  url.protocol = "ws:";
  url.searchParams.set("token", config.controlToken);
  url.searchParams.set("url", request.url);
  url.searchParams.set("headers", JSON.stringify([...request.headers]));
  const protocols =
    request.headers.get("sec-websocket-protocol")?.split(",").map((s) =>
      s.trim()
    ) ?? [];
  const upstream = new native.webSocket(url, protocols);
  upstream.binaryType = "arraybuffer";
  await new Promise((resolve, reject) => {
    upstream.addEventListener("open", resolve, { once: true });
    upstream.addEventListener(
      "error",
      () =>
        reject(
          new Deno.errors.WorkerRequestCancelled("WebSocket upgrade failed"),
        ),
      { once: true },
    );
    signal?.addEventListener("abort", () => {
      upstream.close();
      reject(signal.reason);
    }, { once: true });
  });
  const { socket, response } = Deno.upgradeWebSocket(
    request,
    upstream.protocol ? { protocol: upstream.protocol } : undefined,
  );
  socket.binaryType = "arraybuffer";
  const buffer = [];
  upstream.onmessage = (event) => {
    if (socket.readyState === WebSocket.OPEN) socket.send(event.data);
    else buffer.push(event.data);
  };
  socket.onopen = () => {
    for (const data of buffer) socket.send(data);
    buffer.length = 0;
  };
  socket.onmessage = (event) => {
    if (upstream.readyState === WebSocket.OPEN) upstream.send(event.data);
  };
  const close = (target, event) => {
    if (target.readyState < WebSocket.CLOSING) {
      try {
        target.close(
          event.code === 1005 || event.code === 1006 ? 1000 : event.code,
          event.reason,
        );
      } catch {
        target.close();
      }
    }
  };
  socket.onclose = (event) => close(upstream, event);
  upstream.onclose = (event) => close(socket, event);
  socket.onerror = () => upstream.close();
  upstream.onerror = () => socket.close();
  return response;
}

class UserWorker {
  constructor(key) {
    this.key = key;
  }
  static async create(options) {
    const ready = readyWorkerOptions(options);
    const result = await instrumentCreate(() => {
      const payload = serializeWorkerOptions(ready);
      return rpc("/workers", payload, undefined, true);
    });
    return new UserWorker(result.key);
  }
  static async tryCleanupIdleWorkers(timeoutMs, forcePending = true) {
    // Native explicit cleanup may retire a worker returned by create() before
    // its first fetch. The Go host keeps a short admission lease for unrelated
    // memory-pressure reclamation; public cleanup overrides that lease by
    // default while retaining an opt-out for internal diagnostics.
    return await rpc("/cleanup", { timeoutMs, forcePending });
  }
  static async memStats() {
    return new Map(Object.entries(await rpc("/memory")));
  }
  async fetch(request, options = {}) {
    options.signal?.throwIfAborted();
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      return await proxyWebSocket(this, request, options.signal);
    }
    const requestSignal = options.signal ?? request.signal;
    if (framedTransport) {
      try {
        const response = await framedTransport.request({
          worker: this.key,
          method: request.method,
          url: request.url,
          headers: request.headers,
          body: request.body,
          signal: requestSignal,
        });
        const errorName = response.headers.get("x-go-edge-error");
        if (errorName) {
          const data = await response.json();
          throw new (Deno.errors[errorName] ?? Error)(data.message);
        }
        return response;
      } catch (error) {
        if (!error?.beforeSend) throw error;
      }
    }
    const headers = new Headers(request.headers);
    headers.set(authHeader, config.controlToken);
    headers.set(urlHeader, request.url);
    let body;
    let upload;
    let uploadController;
    let abortUploadFromRequest;
    if (!request.bodyUsed && request.body) {
      const pipe = new TransformStream();
      body = pipe.readable;
      uploadController = new AbortController();
      abortUploadFromRequest = () =>
        uploadController.abort(requestSignal?.reason);
      if (requestSignal?.aborted) abortUploadFromRequest();
      else requestSignal?.addEventListener("abort", abortUploadFromRequest, {
        once: true,
      });
      upload = request.body.pipeTo(pipe.writable, {
        signal: uploadController.signal,
      });
    }
    const fetching = native.fetch(
      config.controlURL + "/workers/" + this.key,
      {
        method: request.method,
        headers,
        body,
        redirect: "manual",
        signal: requestSignal,
      },
    );
    let response;
    try {
      try {
        response = await fetching;
      } catch (error) {
        uploadController?.abort(error);
        if (upload) await Promise.allSettled([upload]);
        throw error;
      }
      const errorName = response.headers.get("x-go-edge-error");
      if (errorName) {
        // Admission errors are response-header complete before the transport
        // needs the request body. Stop that upload so the main worker can
        // replay the still-unconsumed source into a replacement worker.
        uploadController?.abort(
          new DOMException("user worker rejected request admission", "AbortError"),
        );
        if (upload) await Promise.allSettled([upload]);
        const data = await response.json();
        throw new (Deno.errors[errorName] ?? Error)(data.message);
      }
      // Match native UserWorker.fetch: normal responses are not exposed until
      // the request-body transfer has settled, and upload errors do not replace
      // an otherwise valid response.
      if (upload) await Promise.allSettled([upload]);
      return response;
    } finally {
      if (abortUploadFromRequest) {
        requestSignal?.removeEventListener("abort", abortUploadFromRequest);
      }
    }
  }
}

const waitUntil = backgroundTasks.waitUntil;

globalThis.EdgeRuntime = config.kind === "main"
  ? {
    ai: {
      tryCleanupUnusedSession: async () =>
        BigInt(await inferenceCall("/ai/cleanup", {})),
    },
    userWorkers: UserWorker,
    getRuntimeMetrics: () => rpc("/metrics"),
    applySupabaseTag: (src, dest) => {
      const raw = weakGet(originals, src);
      if (raw) weakSet(originals, dest, raw);
    },
    systemMemoryInfo: () => native.systemMemoryInfo(),
    scheduleTermination: () => emit({ type: "terminate" }),
  }
  : config.kind === "event"
  ? { scheduleTermination: () => emit({ type: "terminate" }), builtinTracer, enterSpan,
    TRACING_ENABLED, METRICS_ENABLED }
  : { waitUntil };

if (config.kind === "event") {
  let acceptingEvent = false;
  globalThis.EventManager = class {
    constructor() {
      emit({ type: "ready", port: 0 });
    }
    async nextEvent() {
      if (acceptingEvent) {
        throw new Error("events worker receiver not available");
      }
      acceptingEvent = true;
      try {
        const value = await rpc("/events");
        if (value !== undefined) value.timestamp = new Date().toISOString();
        return { done: value === undefined, value };
      } finally {
        acceptingEvent = false;
      }
    }
    [Symbol.asyncIterator]() {
      return { next: () => this.nextEvent() };
    }
  };
}

const commandError = () =>
  new Error("Spawning subprocesses is not allowed on Supabase Edge Runtime.");
Deno.Command = class {
  output() {
    return Promise.reject(commandError());
  }
  outputSync() {
    throw commandError();
  }
  spawn() {
    throw commandError();
  }
};
Deno.execPath = () =>
  config.kind === "user" ? "/bin/edge-runtime" : "/bin/deno";
Deno.uid = Deno.gid = () => 1000;
Deno.hostname = () => "localhost";
Deno.loadavg = () => [0, 0, 0];
Deno.osRelease = () => "0.0.0-00000000-generic";
Deno.consoleSize = () => ({ columns: 80, rows: 24 });
const osStart = Date.now();
Deno.osUptime = () => Math.floor((Date.now() - osStart) / 1000);
Deno.systemMemoryInfo = () => ({
  total: 0,
  free: 0,
  available: 0,
  buffers: 0,
  cached: 0,
  swapTotal: 0,
  swapFree: 0,
});
Deno.networkInterfaces = () => [
  {
    family: "IPv4",
    name: "lo",
    address: "127.0.0.1",
    netmask: "255.0.0.0",
    scopeid: null,
    cidr: "127.0.0.1/8",
    mac: "00:00:00:00:00:00",
  },
  {
    family: "IPv4",
    name: "eth0",
    address: "10.0.0.10",
    netmask: "255.255.255.0",
    scopeid: null,
    cidr: "10.0.0.10/24",
    mac: "00:00:00:00:00:01",
  },
];
if (config.kind === "user") {
  Deno.memoryUsage = () => ({ ...native.memoryUsage(), rss: 0 });
}
Object.defineProperties(Deno, {
  args: { value: [], writable: false },
  pid: { value: undefined, writable: false },
  mainModule: { get: () => config.entrypoint },
  version: {
    get: () => ({
      deno: "supabase-edge-runtime-1.76.2 (compatible with Deno v2.1.4)",
      v8: "11.6.189.12",
      typescript: "5.1.6",
    }),
  },
});
Object.defineProperties(globalThis, {
  SUPABASE_VERSION: { value: "1.76.2" },
  DENO_VERSION: { value: "2.1.4" },
});
Object.defineProperties(navigator, {
  hardwareConcurrency: { get: () => 1 },
  language: { get: () => "en" },
  languages: { get: () => ["en"] },
  userAgent: { get: () => "Deno/2.1.4 (variant; SupabaseEdgeRuntime/1.76.2)" },
});
// Native does not expose workers or shared-memory allocations in any runtime.
delete globalThis.Worker;
globalThis.SharedArrayBuffer = globalThis.ArrayBuffer;
const wasmMemory = WebAssembly.Memory;
WebAssembly.Memory = function (options) {
  if (options && typeof options === "object" && options.shared === true) {
    throw new TypeError("Creating a shared memory is not supported");
  }
  return new wasmMemory(options);
};
if (config.options.context?.exposeRequestTraceId) {
  Object.defineProperty(globalThis, "getRequestTraceId", {
    get: () => () => requestContext.getStore() ?? undefined,
    configurable: true,
  });
}

const variables = config.kind === "user"
  ? new Map(config.options.envVars ?? [])
  : new Map(Object.entries(config.environment));
if (config.kind === "user") {
  // Node's environment proxy reads engine ops. Populate it only after process
  // and module-loader initialization, so function data cannot configure exec.
  // A denied key remains unreadable through the same engine permission check.
  for (const [key, value] of variables) {
    try { native.env.set(key, value); } catch {}
  }
}
// Native set_env is unsupported; delete_env succeeds without changing the map.
Deno.env = {
  get: (name) => {
    native.env.get(String(name));
    return variables.get(String(name));
  },
  has: (name) => {
    native.env.get(String(name));
    return variables.has(String(name));
  },
  set: () => {
    throw new Deno.errors.NotSupported("The operation is not supported");
  },
  delete: () => {},
  toObject: () => {
    native.env.toObject();
    return Object.fromEntries(variables);
  },
};
// Delete only known engine variables. A restricted env allowlist may deny the
// deletion; in that case the same native permission prevents reading that key.
for (const key of ["DENO_NO_UPDATE_CHECK", "DENO_DIR", "TMPDIR", "NO_COLOR"]) {
  if (!variables.has(key)) {
    try {
      native.env.delete(key);
    } catch {}
  }
}

let fetchFile;
if (config.kind === "user") {
  const fileSystem = installFileSystem(config);
  installPackageFileSystem(config, fileSystem);
  installS3FileSystem(fileSystem, config.s3 ? s3Transport : null);
  fetchFile = createFileFetch(Deno.readFile);
  installNodeFS(fileSystem);
  // Match ext/runtime/js/bootstrap.js: asynchronous supported APIs remain
  // available, selected synchronous APIs are limited to module initialization.
  for (
    const name of [
      "chmod",
      "chmodSync",
      "chown",
      "chownSync",
      "chdir",
      "readLink",
      "readLinkSync",
      "rename",
      "renameSync",
      "truncate",
      "truncateSync",
      "ftruncate",
      "ftruncateSync",
      "futime",
      "futimeSync",
      "File",
      "FsFile",
      "openSync",
      "createSync",
      "seek",
      "seekSync",
      "fstat",
      "fstatSync",
      "fsync",
      "fsyncSync",
      "fdatasync",
      "fdatasyncSync",
      "symlink",
      "symlinkSync",
      "link",
      "linkSync",
      "utime",
      "utimeSync",
    ]
  ) {
    if (Deno[name] !== undefined) {
      Deno[name] = () => {
        throw new Deno.errors.PermissionDenied(`Deno.${name} is blocklisted`);
      };
    }
  }
  for (
    const name of [
      "lstatSync",
      "statSync",
      "removeSync",
      "writeFileSync",
      "writeTextFileSync",
      "readFileSync",
      "readTextFileSync",
      "mkdirSync",
      "makeTempDirSync",
      "makeTempFileSync",
      "readDirSync",
      "copyFileSync",
    ]
  ) {
    const fn = Deno[name];
    Deno[name] = (...args) => {
      if (!runtimeInitializationActive()) {
        if (
          config.options.context?.useReadSyncFileAPI &&
          (name === "readFileSync" || name === "readTextFileSync")
        ) {
          console.error(
            `WARNING: Do not use Deno.${name} inside the async callback. This has performance impacts and will be disallowed in the future.\nUse the async version instead.`,
          );
        } else {throw new Deno.errors.PermissionDenied(
            `Deno.${name} is blocklisted on the current context`,
          );}
      }
      return fn(...args);
    };
  }
  for (
    const name of ["kill", "exit", "addSignalListener", "removeSignalListener"]
  ) {
    Deno[name] = () => {
      if (
        config.options.context?.shouldBootstrapMockFnThrowError
      ) throw new TypeError("called MOCK_FN");
    };
  }
}

{
  const project = config.options.context?.projectRef;
  const ref =
    typeof project === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(project)
      ? project
      : undefined;
  const comment = `(variant; SupabaseEdgeRuntime/1.76.2${
    ref ? `; ref=${ref}` : ""
  })`;
  const hasRules = config.kind === "user" &&
    config.options.traceRateLimitOptions?.rules?.length;
  globalThis.fetch = async (input, init) => {
    const request = new NativeRequest(input, init);
    const requestURL = rawGet.url(request),
      requestSignal = rawGet.signal(request);
    requestSignal.throwIfAborted();
    rejectURLLoopback(requestURL);
    if (fetchFile && stringStartsWith(requestURL, "file:")) {
      return await fetchFile(requestURL, rawGet.method(request), requestSignal);
    }
    if (!request.headers.has("user-agent")) {
      request.headers.set("user-agent", `Deno/2.1.4 ${comment}`);
    } else if (ref && !request.headers.get("user-agent").includes(comment)) {
      request.headers.set(
        "user-agent",
        [request.headers.get("user-agent"), comment].filter(Boolean).join(" "),
      );
    }
    if (hasRules) {
      const trace = requestContext.getStore() ?? "";
      const check = await s3Transport.request("/outbound-check", {
        url: requestURL, trace,
      }, requestSignal);
      if (!check.ok) throw new Error("Outbound rate-limit check failed");
      const result = check.body;
      if (!result.allowed) {
        const suffix = result.retryAfterMs > 0
          ? ` Retry after ${result.retryAfterMs}ms.`
          : "";
        const message = trace
          ? `Rate limit exceeded for trace ${trace}.${suffix}`
          : `Rate limit exceeded for function.${suffix}`;
        throw new Deno.errors.RateLimitError(message, result.retryAfterMs);
      }
    }
    return await instrumentFetch(request, () => native.fetch(
      request,
      init?.client ? { client: init.client } : undefined,
    ));
  };
}

function reportStats() {
  const stats = getHeapStatistics();
  const result = {};
  for (const [key, value] of Object.entries(stats)) {
    result[key.replace(/_([a-z])/g, (_, c) => c.toUpperCase())] = value;
  }
  emit({ type: "stats", stats: result });
}
const inferenceCall = async (path, body) => {
  const binary = body instanceof Uint8Array;
  const response = await s3Transport.request(path, body, undefined, binary);
  if (!response.ok) throw new Error(response.body.message);
  return response.body;
};
installONNX(inferenceCall);
installAI(inferenceCall);
// Native exposes stable, configurable getter-only public namespaces. Keep the
// namespace objects mutable while rejecting assignment to their global names.
for (const name of ["EdgeRuntime", "Supabase"]) {
  const namespace = globalThis[name];
  Object.defineProperty(globalThis, name, {
    get() { return namespace; },
    set: undefined,
    enumerable: false,
    configurable: true,
  });
}

if (!config.resourceMeter) {
 const timer = setInterval(reportStats, 1000);
 Deno.unrefTimer(timer);
}

async function terminate(reason) {
  if (stopping) return;
  stopping = true;
  beforeUnload(reason);
  dispatchEvent(new Event("drain"));
  await backgroundTasks.drain();
  await server?.shutdown();
  dispatchEvent(new Event("unload"));
  native.exit(0);
}
function beforeUnload(reason) {
  dispatchEvent(
    new CustomEvent("beforeunload", {
      cancelable: true,
      detail: { reason: reason ?? null },
    }),
  );
}
function earlyDrop() {
  if (stopping) return;
  stopping = true;
  beforeUnload("early_drop");
  suppressImplicitUnload = true;
  native.exit(0);
}
if (config.resourceMeter) {
  // Native tasks enter the event loop without creating persistent signal ops
  // or timers that would hide a stalled top-level await from Deno.
  installResourceHandler((commands) => {
    if (commands & 1) beforeUnload("wall_clock");
    if (commands & 2) beforeUnload("cpu");
    if (commands & 4) beforeUnload("memory");
    if (commands & 8) earlyDrop();
    if (commands & 16) terminate("termination");
  });
} else {
  native.addSignalListener("SIGTERM", () => terminate("termination"));
  native.addSignalListener("SIGUSR1", () => beforeUnload("wall_clock"));
  native.addSignalListener("SIGUSR2", () => beforeUnload("cpu"));
  native.addSignalListener("SIGINT", earlyDrop);
  native.addSignalListener("SIGHUP", () => beforeUnload("memory"));
}

// Native's main/event Deno namespace has no public exit API. User workers
// receive their separate no-op override above; the host retains native.exit.
if (config.kind !== "user") delete Deno.exit;

try {
  if (config.resourceMeter) {
    const response = await native.fetch(config.controlURL + "/worker-boot", {
      method: "POST", headers: { [authHeader]: config.token, "X-Go-Edge-Worker": config.id },
    });
    if (response.status !== 204) throw new Error("Engine resource boot handshake failed");
  }
  const module = await import(config.runtimeEntrypoint ?? config.entrypoint);
  runtimeInitialized = true;
  const application = config.runtimeEntrypoint ? module.default : module;
  if (!server && typeof application.default?.fetch === "function") {
    Deno.serve(application.default.fetch.bind(application.default));
  }
  if (config.kind === "event") emit({ type: "ready", port: 0 });
  reportStats();
} catch (error) {
  emit({ type: "error", error: String(error?.stack ?? error) });
  native.exit(1);
}
