// Deno 2.1.4 stores these response slots as own symbols. Using the pinned
// engine's representation keeps clone(), prototype getters, header guards and
// body consumption working without replacing public Response/Headers APIs.
const NativeResponse = Response, NativeURL = URL, NativeStream = ReadableStream;
const symbols = Object.getOwnPropertySymbols;
const description = Function.prototype.call.bind(
  Object.getOwnPropertyDescriptor(Symbol.prototype, "description").get,
);
const sample = new NativeResponse();
const slot = symbols(sample).find((s) => description(s) === "response");
const guard = symbols(sample.headers).find((s) => description(s) === "guard");
const getHeaders = Function.prototype.call.bind(
  Object.getOwnPropertyDescriptor(Response.prototype, "headers").get,
);
const addListener = Function.prototype.call.bind(
  EventTarget.prototype.addEventListener,
);
const removeListener = Function.prototype.call.bind(
  EventTarget.prototype.removeEventListener,
);
const abortCheck = Function.prototype.call.bind(
  AbortSignal.prototype.throwIfAborted,
);
const signalReason = Function.prototype.call.bind(
  Object.getOwnPropertyDescriptor(AbortSignal.prototype, "reason").get,
);
const headersInit = { __proto__: null, status: 200, statusText: "OK" };
let installed = false;

export function createFileFetch(readFile) {
  if (installed) throw new Error("File fetch already initialized");
  installed = true;
  if (
    !slot || !guard || !sample[slot] || !Array.isArray(sample[slot].urlList)
  ) {
    throw new Error(
      "File fetch requires the pinned Deno 2.1.4 response representation",
    );
  }
  return async (url, method, signal) => {
    abortCheck(signal);
    if (method !== "GET") {
      throw new TypeError(
        `Fetching files only supports the GET method: received ${method}`,
      );
    }
    let bytes;
    try {
      const path = new NativeURL(url);
      if (path.hostname && path.hostname !== "localhost") {
        throw new Error("Invalid file URL");
      }
      bytes = await readFile(path, { __proto__: null, signal });
    } catch {
      abortCheck(signal);
      throw new TypeError("NetworkError when attempting to fetch resource");
    }
    abortCheck(signal);
    let abort;
    const cleanup = () => removeListener(signal, "abort", abort);
    const stream = new NativeStream({
      type: "bytes",
      start(controller) {
        abort = () => {
          controller.error(signalReason(signal));
          cleanup();
        };
        addListener(signal, "abort", abort, { __proto__: null, once: true });
      },
      pull(controller) {
        if (bytes.byteLength) controller.enqueue(bytes);
        controller.close();
        controller.byobRequest?.respond(0);
        cleanup();
      },
      cancel: cleanup,
    });
    const response = new NativeResponse(stream, headersInit);
    response[slot].type = "basic";
    response[slot].urlList = [url];
    getHeaders(response)[guard] = "immutable";
    return response;
  };
}
