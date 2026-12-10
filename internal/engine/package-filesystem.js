import { posix } from "node:path";

// Capture before the ordinary facade or application code replaces public APIs.
const native = { ...Deno };
const resolve = posix.resolve, dirname = posix.dirname, join = posix.join;
const NativeURL = URL;
const parse = JSON.parse;
const uncurry = (fn) => Function.prototype.call.bind(fn);
const startsWith = uncurry(String.prototype.startsWith);
const slice = uncurry(String.prototype.slice);
const setHas = uncurry(Set.prototype.has), setAdd = uncurry(Set.prototype.add);
const getOwn = Object.hasOwn;
const rawFile = Object.getOwnPropertyDescriptors(Deno.FsFile.prototype);
const call = Reflect.apply;
const NativeReadableStream = ReadableStream,
  NativeWritableStream = WritableStream;
const NotSupported = Deno.errors.NotSupported,
  BadResource = Deno.errors.BadResource;
let installed = false;

export function installPackageFileSystem(config, capabilities) {
  if (installed) throw new Error("Package filesystem already initialized");
  installed = true;
  const previous = { ...Deno };
  const roots = config.npmRoots ?? [];
  const packages = new Set();
  function within(p, root) {
    return p === root || startsWith(p, root + "/");
  }
  function packagePath(input) {
    let p = input;
    if (p instanceof NativeURL) {
      if (p.protocol !== "file:") return null;
      p = decodeURIComponent(p.pathname);
    }
    if (typeof p !== "string") return null;
    const full = resolve(config.servicePath, p);
    let root;
    for (let i = 0; i < roots.length; i++) {
      if (within(full, roots[i])) {
        root = roots[i];
        break;
      }
    }
    if (!root) return null;
    let real;
    try {
      real = native.realPathSync(full);
    } catch (e) {
      // Missing files may still belong to an installed package. Resolve the
      // nearest existing parent before authorizing the eventual NotFound call.
      let parent = dirname(full);
      while (within(parent, root)) {
        try {
          real = join(native.realPathSync(parent), slice(full, parent.length));
          break;
        } catch {}
        if (parent === root) break;
        parent = dirname(parent);
      }
      if (!real) return null;
    }
    if (!within(real, root)) return null; // a package symlink cannot escape
    let parent = dirname(real);
    try {
      if (native.statSync(real).isDirectory) parent = real;
    } catch {}
    while (within(parent, root) && parent !== root) {
      if (setHas(packages, parent)) return full;
      try {
        const pkg = parse(
          native.readTextFileSync(join(parent, "package.json")),
        );
        if (
          getOwn(pkg, "name") && typeof pkg.name === "string" &&
          getOwn(pkg, "version") && typeof pkg.version === "string"
        ) {
          setAdd(packages, parent);
          return full;
        }
      } catch {}
      parent = dirname(parent);
    }
    return null;
  }
  function stat(value) {
    return {
      isFile: value.isFile,
      isDirectory: value.isDirectory,
      isSymlink: value.isSymlink,
      size: value.size,
      mtime: null,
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
  function file(handle) {
    let closed = false, readable, writable;
    const assertOpen = () => {
      if (closed) throw new BadResource("Bad resource ID");
    };
    const unsupported = () => {
      assertOpen();
      throw new NotSupported("The operation is not supported");
    };
    const methods = {
      close() {
        assertOpen();
        call(rawFile.close.value, handle, []);
        closed = true;
      },
      get readable() {
        assertOpen();
        return readable ??= new NativeReadableStream({
          type: "bytes",
          autoAllocateChunkSize: 65536,
          async pull(controller) {
            try {
              const buffer = controller.byobRequest?.view ??
                new Uint8Array(65536);
              const n = await methods.read(buffer);
              if (n === null) {
                controller.close();
                controller.byobRequest?.respond(0);
                methods.close();
              } else if (controller.byobRequest) {
                controller.byobRequest.respond(n);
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
        return writable ??= new NativeWritableStream({
          write: unsupported,
          close() {
            methods.close();
          },
          abort() {
            if (!closed) methods.close();
          },
        });
      },
    };
    for (const name of ["read", "readSync", "seek", "seekSync"]) {
      const fn = rawFile[name].value;
      methods[name] = name.endsWith("Sync")
        ? (...args) => {
          assertOpen();
          return call(fn, handle, args);
        }
        : async (...args) => {
          assertOpen();
          return await call(fn, handle, args);
        };
    }
    for (
      const name of [
        "write",
        "stat",
        "sync",
        "syncData",
        "truncate",
        "lock",
        "unlock",
        "utime",
      ]
    ) {
      methods[name] = async () => unsupported();
      methods[name + "Sync"] = unsupported;
    }
    const writeUnsupported = () => {
      assertOpen();
      throw new NotSupported("not supported");
    };
    methods.write = async () => writeUnsupported();
    methods.writeSync = writeUnsupported;
    return capabilities.virtualFile(methods);
  }
  Deno.open = async (input, options = { read: true }) => {
    const p = packagePath(input);
    if (!p) return await previous.open(input, options);
    if (
      !options.read && !options.write && !options.append && !options.create &&
      !options.createNew && !options.truncate
    ) {
      throw new Error("OpenOptions requires at least one option to be true");
    }
    if (options.truncate && !options.write) {
      throw new Error("'truncate' option requires 'write' option");
    }
    if (
      (options.create || options.createNew) && !options.write && !options.append
    ) {
      throw new Error(
        "'create' or 'createNew' options require 'write' or 'append' option",
      );
    }
    // The native package VFS ignores valid write/create options when opening.
    // Retain a private read-only handle; never expose its physical descriptor.
    return file(await native.open(p, { read: true }));
  };
  for (
    const name of ["readFile", "readTextFile", "stat", "lstat", "realPath"]
  ) {
    const sync = name + "Sync";
    Deno[sync] = (input, ...args) => {
      const p = packagePath(input);
      if (!p) return previous[sync](input, ...args);
      const value = native[sync](p, ...args);
      return name === "stat" || name === "lstat" ? stat(value) : value;
    };
    Deno[name] = async (input, ...args) => {
      const p = packagePath(input);
      if (!p) return await previous[name](input, ...args);
      const value = await native[name](p, ...args);
      return name === "stat" || name === "lstat" ? stat(value) : value;
    };
  }
  Deno.readDirSync = (input) => {
    const p = packagePath(input);
    if (!p) return previous.readDirSync(input);
    return [...native.readDirSync(p)].sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    )[Symbol.iterator]();
  };
  Deno.readDir = async function* (input) {
    const p = packagePath(input);
    if (!p) {
      yield* previous.readDir(input);
      return;
    }
    const entries = [];
    for await (const entry of native.readDir(p)) entries.push(entry);
    yield* entries.sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    );
  };
}
