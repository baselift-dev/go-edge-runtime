// Authenticated fetch runs only in a pristine private engine Worker. Replies use
// shared memory: parent-side MessageEvent constructors have public setter hooks.
const NativeWorker = globalThis.Worker;
const NativeSharedArrayBuffer = globalThis.SharedArrayBuffer;
const NativeMap = Map, NativeError = Error, NativePromise = Promise;
const NativeUint8Array = Uint8Array, NativeInt32Array = Int32Array;
const uncurry = fn => Function.prototype.call.bind(fn);
const post = uncurry(NativeWorker.prototype.postMessage);
const addListener = uncurry(EventTarget.prototype.addEventListener);
const removeListener = uncurry(EventTarget.prototype.removeEventListener);
const preventDefault = uncurry(Event.prototype.preventDefault);
const mapSet = uncurry(Map.prototype.set), mapDelete = uncurry(Map.prototype.delete);
const mapForEach = uncurry(Map.prototype.forEach);
const mapSize = uncurry(Object.getOwnPropertyDescriptor(Map.prototype, "size").get);
const signalAborted = uncurry(Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted").get);
const signalReason = uncurry(Object.getOwnPropertyDescriptor(AbortSignal.prototype, "reason").get);
const nativeWait = Atomics.wait;
const nativeLoad = Atomics.load;
const stringify = JSON.stringify, parse = JSON.parse;
const decode = uncurry(TextDecoder.prototype.decode), define = Object.defineProperty;
const workerURL = new URL("./s3-worker.js", import.meta.url).href;
// Pinned Deno 2.1.4 has one unnamed Worker symbol method for reference counts.
const refSymbols = Object.getOwnPropertySymbols(NativeWorker.prototype).filter(
  symbol => symbol.description === undefined && typeof NativeWorker.prototype[symbol] === "function",
);
if (refSymbols.length !== 1) throw new NativeError("Unsupported private Worker interface");
const reference = uncurry(NativeWorker.prototype[refSymbols[0]]);
const eventType = uncurry(Object.getOwnPropertyDescriptor(Event.prototype, "type").get);
const eventSlots = Object.getOwnPropertySymbols(new EventTarget());
let installed = false;
export function createS3Transport(config) {
  if (installed) throw new NativeError("S3 transport already initialized");
  installed = true;
  const pending = new NativeMap();
  let next = 0, failure, worker;
  const decoder = new TextDecoder();
  // The only parent event contains a null wake notification. It is never
  // dispatched onto EventTarget: public MessageEvent setters cannot obtain the
  // private Worker as event.target, and cannot inspect a credential or reply.
  function dispatchPrivate(event) {
    if (eventType(event) !== "message") {
      preventDefault(event);
      failure = new NativeError("Private runtime transport failed");
    }
    mapForEach(pending, state => {
      if (failure || nativeLoad(state.control, 0) !== 0) state.wake?.();
    });
    return false;
  }
  // A private subclass shields EventTarget's symbol assignments from public
  // prototype setters when construction happens after application import.
  class PrivateWorker extends NativeWorker {}
  for (const symbol of eventSlots) define(PrivateWorker.prototype, symbol, { value: undefined, writable: true });
  define(PrivateWorker.prototype, "dispatchEvent", { value: dispatchPrivate });
  function getWorker() {
    if (!worker) {
      worker = new PrivateWorker(workerURL, { __proto__: null, type: "module", name: "edge-private-transport" });
      post(worker, { __proto__: null, init: { __proto__: null, url: config.controlURL, token: config.token, id: config.id } });
      reference(worker, false);
    }
    return worker;
  }
  function unwrap(reply) {
    if (reply.error) {
      const { name, message, code } = reply.error;
      const error = new (Deno.errors[name] ?? globalThis[name] ?? NativeError)(message);
      if (code) error.code = code;
      throw error;
    }
    return reply.value;
  }
  function parseReply(memory, length) {
    return unwrap(parse(decode(decoder, new NativeUint8Array(memory, 16, length))));
  }
  function parseBinary(memory, length) {
    // Deno Response/ReadableStream reject views backed by SharedArrayBuffer.
    // Copy once at the capability boundary while still avoiding JSON/base64.
    return new NativeUint8Array(new NativeUint8Array(memory, 16, length));
  }
  function decodeBase64(value) {
    if (typeof value !== "string") return value;
    const raw = atob(value);
    const bytes = new NativeUint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes;
  }
  async function call(path, request, signal, encoded = false, binary = false) {
    if (failure) throw failure;
    if (signal && signalAborted(signal)) throw signalReason(signal);
    getWorker();
    const id = ++next;
    const responseBinary = config.framedTransport === true && path === "/s3" && request?.op === "readFile";
    let memory = new NativeSharedArrayBuffer(65536);
    const state = { __proto__: null, control: new NativeInt32Array(memory, 0, 4), aborted: false, wake: undefined };
    let completed = new NativePromise(resolve => { state.wake = resolve; });
    const abort = () => {
      state.aborted = true;
      post(worker, { __proto__: null, id, cancel: true });
      state.wake();
    };
    if (mapSize(pending) === 0) reference(worker, true);
    mapSet(pending, id, state);
    try {
      if (signal) addListener(signal, "abort", abort, { __proto__: null, once: true });
      post(worker, { __proto__: null, id, path, request, encoded, binary, responseBinary, memory });
      for (;;) {
        await completed;
        if (state.aborted) throw signalReason(signal);
        if (failure) throw failure;
        const length = nativeLoad(state.control, 1);
        if (nativeLoad(state.control, 0) === 2) {
          memory = new NativeSharedArrayBuffer(length + 16);
          state.control = new NativeInt32Array(memory, 0, 4);
          completed = new NativePromise(resolve => { state.wake = resolve; });
          post(worker, { __proto__: null, id, take: true, memory });
          continue;
        }
        return nativeLoad(state.control, 2) === 2
          ? parseBinary(memory, length)
          : parseReply(memory, length);
      }
    } finally {
      if (signal) removeListener(signal, "abort", abort);
      mapDelete(pending, id);
      if (mapSize(pending) === 0) reference(worker, false);
    }
  }
  if (config.s3) getWorker();
  return {
    binaryReadFile: config.framedTransport === true,
    async call(request) {
      const value = await call("/s3", request);
      return request?.op === "readFile" && !config.framedTransport
        ? decodeBase64(value)
        : value;
    },
    async request(path, body, signal, binary = false) {
      return await call(path, binary ? body : stringify(body), signal, true, binary);
    },
    sync(request) {
      getWorker();
      if (failure) throw failure;
      const id = ++next;
      const responseBinary = config.framedTransport === true && request?.op === "readFile";
      let memory = new NativeSharedArrayBuffer(65536);
      post(worker, { __proto__: null, id, path: "/s3", request, responseBinary, memory });
      for (;;) {
        const control = new NativeInt32Array(memory, 0, 4);
        if (nativeWait(control, 0, 0, 120000) === "timed-out") throw new NativeError("S3 transport timed out");
        const length = nativeLoad(control, 1);
        if (nativeLoad(control, 0) === 2) {
          memory = new NativeSharedArrayBuffer(length + 16);
          post(worker, { __proto__: null, id, take: true, memory });
          continue;
        }
        const value = new NativeInt32Array(memory, 0, 4)[2] === 2
          ? parseBinary(memory, length)
          : parseReply(memory, length);
        return request?.op === "readFile" && !config.framedTransport
          ? decodeBase64(value)
          : value;
      }
    },
  };
}
