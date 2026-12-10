import { Buffer } from "node:buffer";
let installed = false;
export function installS3FileSystem(capabilities, transport) {
  if (installed) throw new Error("S3 filesystem already initialized");
  installed = true;
  if (!transport) return capabilities;
  const previous = { ...Deno };
  const chunkSize = 1024 * 1024;
  const encoder = new TextEncoder(), decoder = new TextDecoder();
  function path(p) {
    if (p instanceof URL) {
      if (p.protocol !== "file:") throw new TypeError("Must be a file URL");
      p = decodeURIComponent(p.pathname);
    }
    return p;
  }
  const isS3 = (p) => {
    p = path(p);
    return typeof p === "string" && (p === "/s3" || p.startsWith("/s3/"));
  };
  const unsupported = () => {
    throw new Deno.errors.NotSupported("The operation is not supported");
  };
  function stat(value) {
    return {
      ...value,
      mtime: value.mtime ? new Date(value.mtime) : null,
      atime: null,
      birthtime: null,
      ctime: null,
      dev: 0,
      ino: 0,
      mode: 0,
      nlink: 0,
      uid: 0,
      gid: 0,
      rdev: 0,
      blksize: 0,
      blocks: 0,
      isBlockDevice: false,
      isCharDevice: false,
      isFifo: false,
      isSocket: false,
    };
  }
  function openOptions(o = { read: true }) {
    if (
      !o.read && !o.write && !o.append && !o.create && !o.createNew &&
      !o.truncate
    ) throw new Error("OpenOptions requires at least one option to be true");
    if (o.truncate && !o.write) {
      throw new Error("'truncate' option requires 'write' option");
    }
    if ((o.create || o.createNew) && !o.write && !o.append) {
      throw new Error(
        "'create' or 'createNew' options require 'write' or 'append' option",
      );
    }
    return o;
  }
  function file(handle) {
    let closed = false, readable, writable;
    const assertOpen = () => {
      if (closed) throw new Deno.errors.BadResource("Bad resource ID");
    };
    const call = (op, args = {}) => {
      assertOpen();
      return transport.call({ op, handle, ...args });
    };
    const sync = (op, args = {}) => {
      assertOpen();
      return transport.sync({ op, handle, ...args });
    };
    const methods = {
      async read(buffer) {
        if (!(buffer instanceof Uint8Array)) {
          throw new TypeError("Expected Uint8Array");
        }
        if (buffer.length === 0) return 0;
        const data = await call("read", {
          size: Math.min(buffer.length, chunkSize),
        });
        if (data === null) return null;
        // Decode into the caller's storage. A separate decoded Buffer doubles
        // external allocations during large readFile/stream operations.
        return Buffer.from(buffer.buffer, buffer.byteOffset, buffer.byteLength).write(data, "base64");
      },
      readSync(buffer) {
        if (!(buffer instanceof Uint8Array)) {
          throw new TypeError("Expected Uint8Array");
        }
        if (buffer.length === 0) return 0;
        const data = sync("read", { size: Math.min(buffer.length, chunkSize) });
        if (data === null) return null;
        return Buffer.from(buffer.buffer, buffer.byteOffset, buffer.byteLength).write(data, "base64");
      },
      async write(buffer) {
        if (!(buffer instanceof Uint8Array)) {
          throw new TypeError("Expected Uint8Array");
        }
        return await call("write", {
          data: Buffer.from(
            buffer.buffer,
            buffer.byteOffset,
            Math.min(buffer.length, chunkSize),
          ).toString("base64"),
        });
      },
      writeSync(buffer) {
        if (!(buffer instanceof Uint8Array)) {
          throw new TypeError("Expected Uint8Array");
        }
        return sync("write", {
          data: Buffer.from(
            buffer.buffer,
            buffer.byteOffset,
            Math.min(buffer.length, chunkSize),
          ).toString("base64"),
        });
      },
      async stat() {
        return stat(await call("fstat"));
      },
      statSync() {
        return stat(sync("fstat"));
      },
      async sync() {
        await call("sync");
      },
      syncSync() {
        sync("sync");
      },
      async syncData() {
        await call("sync");
      },
      syncDataSync() {
        sync("sync");
      },
      close() {
        assertOpen();
        sync("close");
        closed = true;
      },
      seek: async () => unsupported(),
      seekSync: unsupported,
      truncate: async () => unsupported(),
      truncateSync: unsupported,
      lock: async () => unsupported(),
      lockSync: unsupported,
      unlock: async () => unsupported(),
      unlockSync: unsupported,
      utime: async () => unsupported(),
      utimeSync: unsupported,
      get readable() {
        assertOpen();
        return readable ??= new ReadableStream({
          type: "bytes",
          async pull(controller) {
            try {
              const buffer = new Uint8Array(65536);
              const n = await methods.read(buffer);
              if (n === null) {
                controller.close();
                methods.close();
              } else controller.enqueue(buffer.subarray(0, n));
            } catch (e) {
              controller.error(e);
              if (!closed) methods.close();
            }
          },
          cancel() {
            if (!closed) methods.close();
          },
        });
      },
      get writable() {
        assertOpen();
        return writable ??= new WritableStream({
          async write(buffer) {
            let n = 0;
            while (n < buffer.length) {
              n += await methods.write(buffer.subarray(n));
            }
          },
          close() {
            methods.close();
          },
          abort() {
            if (!closed) methods.close();
          },
        });
      },
    };
    return capabilities.virtualFile(methods);
  }
  const open = async (p, o) =>
    file(
      await transport.call({
        op: "open",
        path: path(p),
        options: openOptions(o),
      }),
    );
  const openSync = (p, o) =>
    file(
      transport.sync({ op: "open", path: path(p), options: openOptions(o) }),
    );
  Deno.open = async (p, o) =>
    isS3(p) ? await open(p, o) : await previous.open(p, o);
  Deno.create = async (p) =>
    isS3(p)
      ? await open(p, { write: true, create: true, truncate: true })
      : await previous.create(p);
  for (const name of ["stat", "lstat", "mkdir", "remove", "copyFile"]) {
    for (const suffix of ["", "Sync"]) {
      const full = name + suffix;
      const request = (p, a) => ({
        op: name,
        path: path(p),
        ...(name === "copyFile"
          ? { dest: path(a) }
          : { recursive: !!a?.recursive }),
      });
      const finish = (v) =>
        name === "stat" || name === "lstat" ? stat(v) : undefined;
      Deno[full] = suffix
        ? (p, ...args) => {
          if (
            !isS3(p) && !(name === "copyFile" && isS3(args[0]))
          ) return previous[full](p, ...args);
          if (
            name === "copyFile" && (!isS3(p) || !isS3(args[0]))
          ) return unsupported();
          return finish(transport.sync(request(p, args[0])));
        }
        : async (p, ...args) => {
          if (!isS3(p) && !(name === "copyFile" && isS3(args[0]))) {
            return await previous[full](p, ...args);
          }
          if (name === "copyFile" && (!isS3(p) || !isS3(args[0]))) {
            return unsupported();
          }
          return finish(await transport.call(request(p, args[0])));
        };
    }
  }
  Deno.readDir = function (p) {
    if (!isS3(p)) return previous.readDir(p);
    return {
      [Symbol.asyncIterator]: async function* () {
        yield* await transport.call({ op: "readDir", path: path(p) });
      },
    };
  };
  Deno.readDirSync = (p) =>
    isS3(p)
      ? transport.sync({ op: "readDir", path: path(p) })
      : previous.readDirSync(p);
  Deno.realPath = async (p) =>
    isS3(p) ? unsupported() : await previous.realPath(p);
  Deno.realPathSync = (p) => isS3(p) ? unsupported() : previous.realPathSync(p);
  function readFileHandleSync(p) {
    const info = transport.sync({ op: "openReadFile", path: path(p) });
    const f = file(info.handle);
    let data, offset = 0;
    const parts = [];
    try {
      data = new Uint8Array(info.size);
      for (;;) {
        const b = offset < data.length
          ? data.subarray(offset, Math.min(data.length, offset + chunkSize))
          : new Uint8Array(offset === data.length ? 1 : chunkSize);
        const n = f.readSync(b);
        if (n === null) break;
        if (offset >= data.length) parts.push(b.subarray(0, n));
        offset += n;
      }
    } finally {
      f.close();
    }
    if (parts.length) {
      const joined = Buffer.concat([data, ...parts]);
      data = new Uint8Array(joined.buffer, joined.byteOffset, joined.byteLength);
    } else data = data.subarray(0, offset);
    return data;
  }
  async function readFileHandleAsync(p) {
    const info = await transport.call({ op: "openReadFile", path: path(p) });
    const f = file(info.handle);
    let data, offset = 0;
    const parts = [];
    try {
      data = new Uint8Array(info.size);
      for (;;) {
        const b = offset < data.length
          ? data.subarray(offset, Math.min(data.length, offset + chunkSize))
          : new Uint8Array(offset === data.length ? 1 : chunkSize);
        const n = await f.read(b);
        if (n === null) break;
        if (offset >= data.length) parts.push(b.subarray(0, n));
        offset += n;
      }
    } finally {
      f.close();
    }
    if (parts.length) {
      const joined = Buffer.concat([data, ...parts]);
      data = new Uint8Array(joined.buffer, joined.byteOffset, joined.byteLength);
    } else data = data.subarray(0, offset);
    return data;
  }
  function readFileSync(p) {
    if (transport.binaryReadFile) {
      return transport.sync({ op: "readFile", path: path(p) });
    }
    try {
      return transport.sync({ op: "readFile", path: path(p), maxBytes: 16 * 1024 * 1024 });
    } catch (error) {
      if (error?.code !== "EFBIG") throw error;
      return readFileHandleSync(p);
    }
  }
  async function readFileAsync(p) {
    if (transport.binaryReadFile) {
      return await transport.call({ op: "readFile", path: path(p) });
    }
    try {
      return await transport.call({ op: "readFile", path: path(p), maxBytes: 16 * 1024 * 1024 });
    } catch (error) {
      if (error?.code !== "EFBIG") throw error;
      return await readFileHandleAsync(p);
    }
  }
  for (const text of [false, true]) {
    for (const sync of [false, true]) {
      const name = "read" + (text ? "Text" : "") + "File" +
        (sync ? "Sync" : "");
      Deno[name] = sync
        ? (p, ...args) => {
          if (!isS3(p)) return previous[name](p, ...args);
          const data = readFileSync(p);
          return text ? decoder.decode(data) : data;
        }
        : async (p, ...args) => {
          if (!isS3(p)) return await previous[name](p, ...args);
          const data = await readFileAsync(p);
          return text ? decoder.decode(data) : data;
        };
      const writeName = "write" + (text ? "Text" : "") + "File" +
        (sync ? "Sync" : "");
      const options = (o) => ({
        write: true,
        create: o?.create ?? true,
        createNew: !!o?.createNew,
        truncate: !o?.append,
        append: !!o?.append,
      });
      const bytes = (data) => text ? encoder.encode(data) : data;
      Deno[writeName] = sync
        ? (p, data, o) => {
          if (!isS3(p)) return previous[writeName](p, data, o);
          const f = openSync(p, options(o));
          try {
            const b = bytes(data);
            for (let n = 0; n < b.length;) n += f.writeSync(b.subarray(n));
          } finally {
            f.close();
          }
        }
        : async (p, data, o) => {
          if (!isS3(p)) return await previous[writeName](p, data, o);
          o?.signal?.throwIfAborted();
          const f = await open(p, options(o));
          try {
            const chunks = data instanceof ReadableStream ? data : [data];
            for await (const part of chunks) {
              o?.signal?.throwIfAborted();
              const b = bytes(part);
              for (let n = 0; n < b.length;) n += await f.write(b.subarray(n));
            }
          } finally {
            f.close();
          }
        };
    }
  }
  for (const name of Object.keys(capabilities)) {
    if (typeof Deno[name] === "function") capabilities[name] = Deno[name];
  }
  return capabilities;
}
