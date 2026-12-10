import { posix } from "node:path";
import nodeFS from "node:fs";
const resolve = posix.resolve, normalize = posix.normalize, join = posix.join;
const call = (fn) => Function.prototype.call.bind(fn);
const startsWith = call(String.prototype.startsWith),
  slice = call(String.prototype.slice),
  split = call(String.prototype.split);
const hasOwn = Object.hasOwn, NativeURL = URL, decodePath = decodeURIComponent;
const toBigInt = BigInt;
const NativeWritableStream = WritableStream, NativeUint8Array = Uint8Array;
const NativeMap = Map, NativeWeakMap = WeakMap;
const mapGet = call(Map.prototype.get), mapSet = call(Map.prototype.set), mapHas = call(Map.prototype.has), mapDelete = call(Map.prototype.delete);
const weakGet = call(WeakMap.prototype.get), weakSet = call(WeakMap.prototype.set), weakHas = call(WeakMap.prototype.has);
const typedByteLength = call(Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "byteLength").get);
const typedSubarray = call(Uint8Array.prototype.subarray), functionHasInstance = call(Function.prototype[Symbol.hasInstance]);
const encodedText = new TextEncoder(), encodeText = call(TextEncoder.prototype.encode);
const toString = String;
const nativeNode = {
  cp: nodeFS.promises.cp,
  cpSync: nodeFS.cpSync,
  lutime: nodeFS.promises.lutimes,
  lutimeSync: nodeFS.lutimesSync,
};
let installed;
// Runtime-owned functions are captured before the user API blocklist is applied.
export function installFileSystem(config) {
  if (installed) throw new Error("Virtual filesystem is already initialized");
  installed = true;
  const fs = { ...Deno };
  const tracked = new NativeMap();
  const streamFiles = new NativeMap(), writableCache = new NativeWeakMap();
  const virtualFiles = new NativeMap();
  let nextVirtual = 2147483647;
  const NativeFile = Deno.FsFile;
  const prototype = Deno.FsFile.prototype;
  const dispose = prototype[Symbol.dispose];
  // The native runtime replaces op_set_raw with a successful no-op.
  prototype.setRaw = function (_mode, options = { __proto__: null }) {
    const _cbreak = options.cbreak ?? false;
  };
  const methods = Object.fromEntries(
    Object.entries(Object.getOwnPropertyDescriptors(prototype)).filter((
      [, d],
    ) => typeof d.value === "function").map(([name, d]) => [name, d.value]),
  );
  const rid = (file) => {
    const symbol = Object.getOwnPropertySymbols(file).find((s) =>
      String(s) === "Symbol(Deno.internal.rid)"
    );
    return file[symbol];
  };
  for (
    const name of [
      "write",
      "writeSync",
      "truncate",
      "truncateSync",
      "sync",
      "syncSync",
      "syncData",
      "syncDataSync",
      "read",
      "readSync",
      "seek",
      "seekSync",
      "stat",
      "statSync",
      "lock",
      "lockSync",
      "unlock",
      "unlockSync",
      "utime",
      "utimeSync",
    ]
  ) {
    prototype[name] = function (...args) {
      const virtual = mapGet(virtualFiles, rid(this));
      if (virtual) return virtual[name](...args);
      const file = mapGet(tracked, rid(this));
      return file && Object.hasOwn(file, name)
        ? file[name](...args)
        : methods[name].apply(this, args);
    };
  }
  prototype.close = function () {
    const id = rid(this);
    const virtual = mapGet(virtualFiles, id);
    if (virtual) return virtual.close();
    const result = methods.close.call(this);
    mapDelete(tracked, id);
    mapDelete(streamFiles, id);
    return result;
  };
  // Deno's disposer uses core.tryClose directly, so it must dispatch virtual
  // resources too. Repeated disposal is deliberately silent, unlike close().
  prototype[Symbol.dispose] = function () {
    const id = rid(this);
    const virtual = mapGet(virtualFiles, id);
    if (virtual) return virtual.close();
    const result = dispose.call(this);
    mapDelete(tracked, id);
    mapDelete(streamFiles, id);
    return result;
  };
  for (const name of ["readable", "writable"]) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
    Object.defineProperty(prototype, name, {
      ...descriptor,
      get() {
        const id = rid(this), virtual = mapGet(virtualFiles, id);
        if (virtual) return virtual[name];
        if (name === "writable") {
          if (weakHas(writableCache, this)) return weakGet(writableCache, this);
          const file = mapGet(streamFiles, id);
          if (file) {
            const stream = new NativeWritableStream({
              async write(chunk) {
                try {
                  if (!functionHasInstance(NativeUint8Array, chunk)) throw new TypeError("Expected Uint8Array");
                  let offset = 0;
                  while (offset < typedByteLength(chunk)) offset += await file.write(typedSubarray(chunk, offset));
                } catch (error) { file.close(); throw error; }
              },
              close() { file.close(); },
              abort() { file.close(); },
            });
            weakSet(writableCache, this, stream);
            return stream;
          }
        }
        return descriptor.get.call(this);
      },
    });
  }
  let usage = 0, needsSync = false;
  // The host carries the exact usize as a decimal string, avoiding JSON's
  // float64 rounding for quotas above 2^53. Usage remains bounded file sizes.
  const rawQuota = config.tmpQuota ?? config.options.tmpFsConfig?.quota;
  let quota = null;
  if (rawQuota != null && rawQuota !== Infinity) {
    if ((typeof rawQuota === "number" && Number.isSafeInteger(rawQuota) && rawQuota >= 0) ||
        (typeof rawQuota === "string" && /^[0-9]+$/.test(rawQuota))) {
      quota = toBigInt(rawQuota);
    } else throw new TypeError("tmpFsConfig.quota must be a nonnegative integer");
  }
  function inputPath(p) {
    if (p instanceof NativeURL) {
      if (p.protocol !== "file:") throw new TypeError("Must be a file URL");
      p = decodePath(p.pathname);
    }
    if (typeof p !== "string") {
      throw new TypeError("Path must be a string or file URL");
    }
    return p;
  }
  function path(p) {
    p = inputPath(p);
    const full = resolve(config.servicePath, p);
    const staticFile = config.staticFiles && hasOwn(config.staticFiles, full)
      ? config.staticFiles[full]
      : undefined;
    // Extracted module URLs may physically live below /tmp, but belong to the
    // archive namespace. Only declared resource snapshots are readable there.
    if (config.bundleRoot && startsWith(full, config.bundleRoot + "/")) {
      return { tmp: false, physical: staticFile, original: p };
    }
    if (p === "/tmp" || startsWith(p, "/tmp/")) {
      const relative = p === "/tmp" ? "" : normalize(slice(p, 4));
      let depth = 0;
      const parts = split(slice(p, 5), "/");
      for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (part === "..") {
          if (--depth < 0) throw new TypeError("Invalid path");
        } else if (part && part !== ".") depth++;
      }
      // Resolve relative to the virtual root; host paths are never returned to callers.
      return { tmp: true, physical: config.tmp + relative, original: p };
    }
    return {
      tmp: false,
      physical: staticFile,
      original: p,
    };
  }
  const notSupported = () => {
    throw new Deno.errors.NotSupported("The operation is not supported");
  };
  function tmp(p) {
    const result = path(p);
    if (!result.tmp) notSupported();
    return result.physical;
  }
  function readTarget(p) {
    const result = path(p);
    if (!result.tmp && !result.physical) {
      throw Object.assign(
        new Deno.errors.NotFound("path not found: " + result.original),
        { code: "ENOENT" },
      );
    }
    return result;
  }
  function read(p) {
    return readTarget(p).physical;
  }
  function syncUsage(dir = config.tmp) {
    let n = 0;
    for (const e of fs.readDirSync(dir)) {
      const p = join(dir, e.name);
      n += e.isDirectory ? syncUsage(p) : fs.statSync(p).size;
    }
    return n;
  }
  function reserve(n, operation = "") {
    if (needsSync) {
      usage = syncUsage();
      needsSync = false;
    }
    if (quota !== null && toBigInt(usage) + toBigInt(n) > quota) {
      throw new Error(
        "filesystem quota exceeded" + (operation ? ": " + operation : ""),
      );
    }
    usage += n;
    return () => {
      usage -= n;
    };
  }
  function bytes(data, text) {
    return text ? encodeText(encodedText, data) : data;
  }
  for (
    const name of [
      "readFile",
      "readFileSync",
      "readTextFile",
      "readTextFileSync",
    ]
  ) {
    const annotate = (error) => {
      if (error.name === "NotFound") error.code = "ENOENT";
      return error;
    };
    Deno[name] = name.endsWith("Sync")
      ? (p, ...args) => {
        try {
          return fs[name](read(p), ...args);
        } catch (e) {
          throw annotate(e);
        }
      }
      : async (p, ...args) => {
        try {
          const target = readTarget(p);
          // Native static/archive files are memory-backed and their async
          // reads settle during the initial V8 module evaluation. Use the
          // captured synchronous primitive for the same immutable snapshots
          // so top-level await observes the same initialization boundary.
          if (!target.tmp) {
            return fs[name + "Sync"](target.physical, ...args);
          }
          return await fs[name](target.physical, ...args);
        } catch (e) {
          throw annotate(e);
        }
      };
  }
  for (
    const name of [
      "mkdir",
      "mkdirSync",
      "remove",
      "removeSync",
      "stat",
      "statSync",
      "lstat",
      "lstatSync",
      "readDir",
      "readDirSync",
      "realPath",
      "realPathSync",
    ]
  ) {
    Deno[name] = (p, ...args) => {
      if (name.startsWith("remove")) needsSync = true;
      return fs[name](tmp(p), ...args);
    };
  }
  for (
    const name of [
      "writeFile",
      "writeTextFile",
      "writeFileSync",
      "writeTextFileSync",
    ]
  ) {
    const text = name.includes("Text"), sync = name.endsWith("Sync");
    const write = (p, data, options) => {
      const target = tmp(p);
      if (data instanceof ReadableStream) {
        if (sync) throw new TypeError("Synchronous writes require a buffer");
        return writeStream(p, data, options, text);
      }
      if (text) data = toString(data);
      const buf = bytes(data, text);
      const release = reserve(
        typedByteLength(buf),
        "writefile '" + inputPath(p) + "'",
      );
      try {
        const result = fs[name](target, data, options);
        if (!sync) {
          return result.catch((error) => {
            release();
            throw error;
          });
        }
        return result;
      } catch (error) {
        release();
        throw error;
      }
    };
    Deno[name] = sync ? write : async (...args) => await write(...args);
  }
  async function writeStream(p, stream, options, text) {
    const file = await Deno.open(p, {
      write: true,
      create: true,
      truncate: !options?.append,
      append: !!options?.append,
    });
    try {
      for await (const chunk of stream) {
        const buf = bytes(chunk, text);
        let written = 0;
        while (written < buf.length) {
          written += await file.write(buf.subarray(written));
        }
      }
    } finally {
      file.close();
    }
  }
  for (const name of ["copyFile", "copyFileSync"]) {
    Deno[name] = name.endsWith("Sync")
      ? (a, b) => {
        const source = tmp(a), dest = tmp(b);
        const release = reserve(fs.statSync(source).size);
        try { return fs[name](source, dest); }
        catch (error) { release(); needsSync = true; throw error; }
      }
      : async (a, b) => {
        const source = tmp(a), dest = tmp(b);
        const release = reserve((await fs.stat(source)).size);
        try { return await fs[name](source, dest); }
        catch (error) { release(); needsSync = true; throw error; }
      };
  }
  const virtual = (p) => "/tmp" + slice(p, config.tmp.length);
  for (
    const name of [
      "makeTempDir",
      "makeTempDirSync",
      "makeTempFile",
      "makeTempFileSync",
    ]
  ) {
    const create = (options = {}) =>
      fs[name]({ ...options, dir: tmp(options.dir ?? "/tmp") });
    Deno[name] = name.endsWith("Sync")
      ? (options) => virtual(create(options))
      : async (options) => virtual(await create(options));
  }
  function wrap(file) {
    const write = methods.write.bind(file),
      writeSync = methods.writeSync.bind(file);
    const truncate = methods.truncate.bind(file),
      truncateSync = methods.truncateSync.bind(file);
    file.write = async (buf) => {
      const release = reserve(typedByteLength(buf));
      try {
        const n = await write(buf);
        usage -= typedByteLength(buf) - n;
        return n;
      } catch (e) {
        release();
        throw e;
      }
    };
    file.writeSync = (buf) => {
      const release = reserve(typedByteLength(buf));
      try {
        const n = writeSync(buf);
        usage -= typedByteLength(buf) - n;
        return n;
      } catch (e) {
        release();
        throw e;
      }
    };
    file.truncate = async (len) => {
      const delta = (len ?? 0) - (await file.stat()).size;
      const release = reserve(Math.max(0, delta));
      try {
        await truncate(len);
        if (delta < 0) usage = Math.max(0, usage + delta);
      } catch (e) {
        release();
        throw e;
      }
    };
    file.truncateSync = (len) => {
      const delta = (len ?? 0) - file.statSync().size;
      const release = reserve(Math.max(0, delta));
      try {
        truncateSync(len);
        if (delta < 0) usage = Math.max(0, usage + delta);
      } catch (e) {
        release();
        throw e;
      }
    };
    for (const name of ["sync", "syncSync", "syncData", "syncDataSync"]) {
      const fn = methods[name].bind(file);
      file[name] = (...args) => {
        needsSync = true;
        return fn(...args);
      };
    }
    // Route stream writes through the same budget as explicit file writes.
    // Native's raw stream bypasses TmpObject accounting; that defect is fixed.
    const id = rid(file), guardedWrite = file.write;
    mapSet(streamFiles, id, {
      write: guardedWrite,
      close() { dispose.call(file); mapDelete(tracked, id); mapDelete(streamFiles, id); },
    });
    mapSet(tracked, id, file);
    return file;
  }
  Deno.open = async (p, options) => {
    const r = path(p);
    if (!r.tmp) throw new Deno.errors.NotFound("entity not found");
    return wrap(await fs.open(r.physical, options));
  };
  Deno.create = async (p) => wrap(await fs.create(tmp(p)));
  Deno.cwd = () => "";
  const capabilities = {
    virtualFile(methods) {
      const id = nextVirtual--;
      const file = new NativeFile(id, Symbol.for("Deno.internal.FsFile"));
      const close = methods.close;
      methods.close = () => {
        const result = close();
        mapDelete(virtualFiles, id);
        return result;
      };
      mapSet(virtualFiles, id, methods);
      return file;
    },
    virtualFD(fd) {
      return mapGet(virtualFiles, fd);
    },
    reserveFD(fd, n) {
      if (!mapHas(tracked, fd)) return () => {};
      const release = reserve(n);
      let finished = false;
      return (written) => {
        if (finished) return;
        finished = true;
        release();
        usage += written;
      };
    },
    forgetFD(fd) {
      mapDelete(tracked, fd); mapDelete(streamFiles, fd);
    },
    cpSync(a, b) {
      const source = tmp(a),
        dest = tmp(b),
        release = reserve(fs.statSync(source).isDirectory ? syncUsage(source) : fs.statSync(source).size);
      try { return nativeNode.cpSync(source, dest, { recursive: true }); }
      catch (error) { release(); needsSync = true; throw error; }
    },
    async cp(a, b) {
      const source = tmp(a),
        dest = tmp(b),
        release = reserve(fs.statSync(source).isDirectory ? syncUsage(source) : fs.statSync(source).size);
      try { return await nativeNode.cp(source, dest, { recursive: true }); }
      catch (error) { release(); needsSync = true; throw error; }
    },
    lutimeSync(p, a, m) {
      return nativeNode.lutimeSync(tmp(p), a, m);
    },
    async lutime(p, a, m) {
      return await nativeNode.lutime(tmp(p), a, m);
    },
  };
  for (
    const name of [
      "readFile",
      "readFileSync",
      "readTextFile",
      "readTextFileSync",
      "writeFile",
      "writeFileSync",
      "writeTextFile",
      "writeTextFileSync",
      "remove",
      "removeSync",
      "mkdir",
      "mkdirSync",
      "makeTempDir",
      "makeTempDirSync",
      "readDir",
      "readDirSync",
      "stat",
      "statSync",
      "lstat",
      "lstatSync",
      "realPath",
      "realPathSync",
      "copyFile",
      "copyFileSync",
      "open",
      "create",
    ]
  ) capabilities[name] = Deno[name];
  return capabilities;
}
