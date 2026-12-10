// Deliberately replace public builtins. Only booleans leave this worker.
const seen = {
  stringify: false,
  toJSON: false,
  encode: false,
  headers: false,
  request: false,
  weakMap: false,
  arrayIterator: false,
};
const stringify = JSON.stringify;
const encode = TextEncoder.prototype.encode;
const NativeHeaders = Headers;
const get = Headers.prototype.get;
const entries = Headers.prototype.entries;
const iterator = Headers.prototype[Symbol.iterator];
const requestHeaders = Object.getOwnPropertyDescriptor(
  Request.prototype,
  "headers",
)!;
const NativeRequest = Request;
const weakSet = WeakMap.prototype.set;
const weakGet = WeakMap.prototype.get;
const arrayIterator = Array.prototype[Symbol.iterator];
const inspectRaw = (value: unknown) => {
  if (
    value instanceof NativeRequest &&
    get.call(requestHeaders.get!.call(value), "x-go-edge-token")
  ) seen.weakMap = true;
};
WeakMap.prototype.set = function (key, value) {
  inspectRaw(value);
  return weakSet.call(this, key, value);
};
WeakMap.prototype.get = function (key) {
  const value = weakGet.call(this, key);
  inspectRaw(value);
  return value;
};
Array.prototype[Symbol.iterator] = function () {
  if (this[0] === "x-go-edge-token" && this[1]) seen.arrayIterator = true;
  return arrayIterator.call(this);
};
const inspect = (headers: unknown) => {
  if (
    headers instanceof NativeHeaders && get.call(headers, "x-go-edge-token")
  ) seen.headers = true;
};
JSON.stringify = function (value, ...args) {
  if (value && typeof value.token === "string" && value.token) {
    seen.stringify = true;
  }
  return stringify(value, ...args);
};
Object.defineProperty(Object.prototype, "toJSON", {
  configurable: true,
  value: function () {
    if (typeof this.token === "string" && this.token) seen.toJSON = true;
    return this;
  },
});
TextEncoder.prototype.encode = function (value) {
  if (typeof value === "string" && /"token":"[^"]+"/.test(value)) {
    seen.encode = true;
  }
  return encode.call(this, value);
};
globalThis.Headers = class extends NativeHeaders {
  constructor(value) {
    inspect(value);
    super(value);
  }
};
NativeHeaders.prototype.get = function (key) {
  inspect(this);
  return get.call(this, key);
};
NativeHeaders.prototype.entries = function () {
  inspect(this);
  return entries.call(this);
};
NativeHeaders.prototype[Symbol.iterator] = function () {
  inspect(this);
  return iterator.call(this);
};
Object.defineProperty(Request.prototype, "headers", {
  ...requestHeaders,
  get() {
    const headers = requestHeaders.get!.call(this);
    if (get.call(headers, "x-go-edge-token")) seen.request = true;
    return headers;
  },
});
console.log("bridge isolation probe initialized");
Deno.serve(() => {
  console.log("bridge isolation probe request");
  return new Response(stringify(seen), {
    headers: { "content-type": "application/json" },
  });
});
