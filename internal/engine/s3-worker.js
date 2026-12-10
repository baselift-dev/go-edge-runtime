// This module only runs in the runtime's private worker. No endpoint, token or
// shared buffer is exported into the function's global scope.
if (
  typeof WorkerGlobalScope === "undefined" ||
  !(globalThis instanceof WorkerGlobalScope)
) {
  throw new Error("S3 transport requires the private runtime worker");
}
let config;
const active = new Map();
const replies = new Map();
const encoder = new TextEncoder();
function signalReply(message, kind, length, status) {
  const control = new Int32Array(message.memory, 0, 4);
  Atomics.store(control, 2, kind);
  Atomics.store(control, 1, length);
  Atomics.store(control, 0, status);
  Atomics.notify(control, 0);
  postMessage(null); // Wake the parent event loop; the reply stays in shared memory.
}
function deliver(message, reply) {
  const data = encoder.encode(JSON.stringify(reply));
  if (data.length > message.memory.byteLength - 16) {
    // Keep the original value; the take path must not stringify encoded bytes.
    replies.set(message.id, { binary: false, reply });
    signalReply(message, 1, data.length, 2);
  } else {
    new Uint8Array(message.memory, 16, data.length).set(data);
    signalReply(message, 1, data.length, 1);
  }
}
function deliverBytes(message, data) {
  if (data.length > message.memory.byteLength - 16) {
    replies.set(message.id, { binary: true, data });
    signalReply(message, 2, data.length, 2);
  } else {
    new Uint8Array(message.memory, 16, data.length).set(data);
    signalReply(message, 2, data.length, 1);
  }
}
onmessage = async ({ data: message }) => {
  if (message.init) {
    if (config) throw new Error("S3 transport already initialized");
    config = message.init;
    return;
  }
  if (message.cancel) {
    active.get(message.id)?.abort();
    replies.delete(message.id);
    return;
  }
  if (message.take) {
    const reply = replies.get(message.id);
    replies.delete(message.id);
    if (reply?.binary) deliverBytes(message, reply.data);
    else deliver(message, reply?.reply);
    return;
  }
  const controller = new AbortController();
  active.set(message.id, controller);
  try {
    const wantsBinary = message.responseBinary === true && message.path === "/s3";
    const response = await fetch(config.url + message.path, {
      method: "POST",
      headers: {
        "content-type": message.binary ? "application/octet-stream" : "application/json",
        "accept": wantsBinary ? "application/octet-stream" : "application/json",
        "x-go-edge-token": config.token,
        "x-go-edge-worker": config.id,
      },
      body: message.encoded ? message.request : JSON.stringify(message.request),
      signal: controller.signal,
    });
    if (wantsBinary && response.ok) {
      deliverBytes(message, new Uint8Array(await response.arrayBuffer()));
      return;
    }
    const value = await response.json();
    deliver(message, message.path === "/s3"
      ? (response.ok ? { value } : { error: value })
      : { value: { ok: response.ok, status: response.status, body: value } });
  } catch (error) {
    deliver(message, { error: { name: "Error", message: error.message } });
  } finally {
    active.delete(message.id);
  }
};
