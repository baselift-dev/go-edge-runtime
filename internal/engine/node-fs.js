// Most Deno 2.1.4 Node FS polyfills call the public Deno filesystem. Keep that
// implementation (including its argument validation and native blocklist), and
// adapt the few paths that use internal ops/file descriptors directly.
import native from "node:fs";
import builtinPromises from "node:fs/promises";
import { Buffer } from "node:buffer";

export * from "node:fs";
const original = { ...native };
const originalPromises = { ...builtinPromises };
let capabilities;
const fs = () => {
  if (!capabilities) throw new Error("Node filesystem is not initialized");
  return capabilities;
};

function countWrite(data, offset, length) {
  if (typeof data === "string") {
    return Buffer.byteLength(
      data,
      typeof length === "string" ? length : "utf8",
    );
  }
  if (!ArrayBuffer.isView(data)) return 0; // Let the engine report the type error.
  offset = typeof offset === "number" ? offset : 0;
  length = typeof length === "number" ? length : data.byteLength - offset;
  return Number.isSafeInteger(offset) && offset >= 0 &&
      Number.isSafeInteger(length) && length >= 0 &&
      offset + length <= data.byteLength
    ? length
    : 0;
}
function callbackWrite(name, args, n) {
  const cbIndex = args.findLastIndex((v) => typeof v === "function");
  if (cbIndex < 0) return original[name](...args);
  const cb = args[cbIndex];
  const virtual = fs().virtualFD(args[0]);
  if (virtual) {
    Promise.resolve().then(async () => {
      if (name === "writev") {
        const position = typeof args[2] === "number" ? args[2] : null;
        if (position !== null) await virtual.seek(position, 0);
        let written = 0;
        for (const data of args[1]) {
          written += await virtualWriteAll(
            virtual,
            Buffer.from(data.buffer, data.byteOffset, data.byteLength),
          );
        }
        return written;
      }
      const { data, position } = writeArguments(args);
      if (position !== null) await virtual.seek(position, 0);
      return await virtualWriteAll(virtual, data);
    }).then((written) => cb(null, written, args[1]), cb);
    return;
  }
  let done;
  try {
    done = fs().reserveFD(args[0], n);
  } catch (error) {
    queueMicrotask(() => cb(error));
    return;
  }
  args[cbIndex] = (error, written, ...rest) => {
    done(error ? 0 : written);
    cb(error, written, ...rest);
  };
  try {
    return original[name](...args);
  } catch (error) {
    done(0);
    throw error;
  }
}
function writeArguments(args) {
  const input = args[1];
  if (typeof input === "string") {
    return {
      data: Buffer.from(input, typeof args[3] === "string" ? args[3] : "utf8"),
      position: typeof args[2] === "number" ? args[2] : null,
    };
  }
  if (!ArrayBuffer.isView(input)) {
    throw new TypeError("buffer must be a string or an ArrayBufferView");
  }
  const offset = typeof args[2] === "number" ? args[2] : 0,
    length = typeof args[3] === "number" ? args[3] : input.byteLength - offset;
  if (
    !Number.isInteger(offset) || !Number.isInteger(length) || offset < 0 ||
    length < 0 || offset + length > input.byteLength
  ) throw new RangeError("offset and length are outside the buffer");
  return {
    data: Buffer.from(input.buffer, input.byteOffset + offset, length),
    position: typeof args[4] === "number" ? args[4] : null,
  };
}
async function virtualWriteAll(file, data) {
  let written = 0;
  while (written < data.length) {
    written += await file.write(data.subarray(written));
  }
  return written;
}
export function write(...args) {
  return callbackWrite("write", args, countWrite(args[1], args[2], args[3]));
}
export function writev(...args) {
  const n = Array.isArray(args[1])
    ? args[1].reduce((n, v) => n + (v.byteLength ?? 0), 0)
    : 0;
  return callbackWrite("writev", args, n);
}
function syncWrite(name, args, n) {
  const virtual = fs().virtualFD(args[0]);
  if (virtual) {
    const { data, position } = name === "writevSync"
      ? {
        data: Buffer.concat(args[1]),
        position: typeof args[2] === "number" ? args[2] : null,
      }
      : writeArguments(args);
    if (position !== null) virtual.seekSync(position, 0);
    let written = 0;
    while (written < data.length) {
      written += virtual.writeSync(data.subarray(written));
    }
    return written;
  }
  const done = fs().reserveFD(args[0], n);
  try {
    const written = original[name](...args);
    done(written);
    return written;
  } catch (e) {
    done(0);
    throw e;
  }
}
export function writeSync(...args) {
  return syncWrite("writeSync", args, countWrite(args[1], args[2], args[3]));
}
export function writevSync(...args) {
  return syncWrite(
    "writevSync",
    args,
    Array.isArray(args[1])
      ? args[1].reduce((n, v) => n + (v.byteLength ?? 0), 0)
      : 0,
  );
}
export function close(fd, cb) {
  const virtual = fs().virtualFD(fd);
  if (virtual) {
    queueMicrotask(() => {
      try {
        virtual.close();
        cb(null);
      } catch (e) {
        cb(e);
      }
    });
    return;
  }
  return original.close(fd, (error) => {
    if (!error) fs().forgetFD(fd);
    cb(error);
  });
}
export function closeSync(fd) {
  const virtual = fs().virtualFD(fd);
  if (virtual) return virtual.close();
  original.closeSync(fd);
  fs().forgetFD(fd);
}

function readArguments(args) {
  let buffer = args[1], offset = 0, length, position = null;
  if (typeof buffer === "function") buffer = Buffer.alloc(16384);
  else if (!ArrayBuffer.isView(buffer)) {
    const options = buffer ?? {};
    buffer = options.buffer ?? Buffer.alloc(16384);
    offset = options.offset ?? 0;
    length = options.length;
    position = options.position ?? null;
  } else if (args[2] && typeof args[2] === "object") {
    offset = args[2].offset ?? 0;
    length = args[2].length;
    position = args[2].position ?? null;
  } else {
    offset = typeof args[2] === "number" ? args[2] : 0;
    length = typeof args[3] === "number" ? args[3] : undefined;
    position = typeof args[4] === "number" ? args[4] : null;
  }
  length ??= buffer.byteLength - offset;
  if (!ArrayBuffer.isView(buffer)) {
    throw new TypeError("buffer must be an ArrayBufferView");
  }
  if (
    !Number.isInteger(offset) || !Number.isInteger(length) || offset < 0 ||
    length < 0 || offset + length > buffer.byteLength
  ) throw new RangeError("offset and length are outside the buffer");
  return {
    buffer,
    data: new Uint8Array(buffer.buffer, buffer.byteOffset + offset, length),
    position,
  };
}
export function read(...args) {
  const virtual = fs().virtualFD(args[0]);
  if (!virtual) return original.read(...args);
  const cb = args.findLast((v) => typeof v === "function");
  if (!cb) throw new TypeError("callback is required");
  let data;
  Promise.resolve().then(async () => {
    data = readArguments(args);
    if (data.position !== null && data.position >= 0) {
      await virtual.seek(data.position, 0);
    }
    return await virtual.read(data.data) ?? 0;
  }).then((n) => cb(null, n, data.buffer), cb);
}
export function readSync(...args) {
  const virtual = fs().virtualFD(args[0]);
  if (!virtual) return original.readSync(...args);
  const data = readArguments(args);
  if (data.position !== null && data.position >= 0) {
    virtual.seekSync(data.position, 0);
  }
  return virtual.readSync(data.data) ?? 0;
}
export function readv(...args) {
  const virtual = fs().virtualFD(args[0]);
  if (!virtual) return original.readv(...args);
  const cb = args.at(-1);
  Promise.resolve().then(async () => {
    if (typeof args[2] === "number" && args[2] >= 0) {
      await virtual.seek(args[2], 0);
    }
    let total = 0;
    for (const data of args[1]) {
      const n = await virtual.read(
        new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
      ) ?? 0;
      total += n;
      if (n < data.byteLength) break;
    }
    return total;
  }).then((n) => cb(null, n, args[1]), cb);
}
export function readvSync(...args) {
  const virtual = fs().virtualFD(args[0]);
  if (!virtual) return original.readvSync(...args);
  if (typeof args[2] === "number" && args[2] >= 0) virtual.seekSync(args[2], 0);
  let total = 0;
  for (const data of args[1]) {
    const n = virtual.readSync(
      new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
    ) ?? 0;
    total += n;
    if (n < data.byteLength) break;
  }
  return total;
}

// Native lchown targets TmpFs's unsupported ownership operation.
export function lchownSync() {
  throw new Deno.errors.NotSupported("not supported");
}
export function lchown(...args) {
  const cb = args.at(-1);
  queueMicrotask(() => {
    try {
      lchownSync();
    } catch (e) {
      cb(e);
    }
  });
}
export function lutimesSync(p, a, m) {
  return fs().lutimeSync(p, a, m);
}
export function lutimes(p, a, m, cb) {
  fs().lutime(p, a, m).then(() => cb(null), cb);
}

// Native cp dispatches directly to the virtual filesystem, including its own
// copy quota. Use the same VFS here instead of exposing physical host paths.
export function cpSync(a, b, _options) {
  return fs().cpSync(a, b);
}
export function cp(a, b, options, cb) {
  if (typeof options === "function") cb = options;
  fs().cp(a, b).then(() => cb(null), cb);
}
function streamOptions(options) {
  if (typeof options === "string") options = { encoding: options };
  return {
    ...options,
    fs: options?.fs ??
      {
        ...original,
        read,
        readv,
        readSync,
        readvSync,
        write,
        writev,
        writeSync,
        writevSync,
        close,
        closeSync,
      },
  };
}
export function createReadStream(p, options) {
  return original.createReadStream(p, streamOptions(options));
}
export function createWriteStream(p, options) {
  return original.createWriteStream(p, streamOptions(options));
}
export class ReadStream extends original.ReadStream {
  constructor(p, options) {
    super(p, streamOptions(options));
  }
}
export class WriteStream extends original.WriteStream {
  constructor(p, options) {
    super(p, streamOptions(options));
  }
}
async function open(...args) {
  const handle = await originalPromises.open(...args);
  const fd = handle.fd, originalClose = handle.close.bind(handle);
  handle.close = async () => {
    const virtual = fs().virtualFD(fd);
    if (virtual) virtual.close();
    else await originalClose();
    fs().forgetFD(fd);
    // The pinned native Deno Node facade resolves FileHandle.close() with
    // null. Preserve that observable value for virtual handles as well as
    // physical handles instead of leaking an implementation-defined
    // undefined from this adapter.
    return null;
  };
  if (fs().virtualFD(fd)) {
    handle.read = (...args) =>
      new Promise((resolve, reject) =>
        read(
          fd,
          ...args,
          (error, bytesRead, buffer) =>
            error ? reject(error) : resolve({ bytesRead, buffer }),
        )
      );
    if (typeof handle.readv === "function") {
      handle.readv = (...args) =>
        new Promise((resolve, reject) =>
          readv(
            fd,
            ...args,
            (error, bytesRead, buffers) =>
              error ? reject(error) : resolve({ bytesRead, buffers }),
          )
        );
    }
    if (typeof handle.writev === "function") {
      handle.writev = (...args) =>
        new Promise((resolve, reject) =>
          writev(
            fd,
            ...args,
            (error, bytesWritten, buffers) =>
              error ? reject(error) : resolve({ bytesWritten, buffers }),
          )
        );
    }
  }
  handle.write = (...args) =>
    new Promise((resolve, reject) =>
      write(
        fd,
        ...args,
        (error, bytesWritten, buffer) =>
          error ? reject(error) : resolve({ bytesWritten, buffer }),
      )
    );
  return handle;
}
export const promises = {
  ...originalPromises,
  open,
  cp: (a, b, _options) => fs().cp(a, b),
  lchown: async () => lchownSync(),
  lutimes: (p, a, m) => fs().lutime(p, a, m),
};
const adapted = {
  ...original,
  read,
  readv,
  readSync,
  readvSync,
  write,
  writev,
  writeSync,
  writevSync,
  close,
  closeSync,
  lchown,
  lchownSync,
  lutimes,
  lutimesSync,
  cp,
  cpSync,
  createReadStream,
  createWriteStream,
  ReadStream,
  WriteStream,
  promises,
};
export function installNodeFS(value) {
  if (capabilities) throw new Error("Node filesystem is already initialized");
  capabilities = value;
  // CommonJS and default imports share these mutable builtin exports. Named ESM
  // exports are overlaid through the generated import map.
  Object.assign(native, adapted);
  Object.assign(builtinPromises, promises);
}
export default adapted;
