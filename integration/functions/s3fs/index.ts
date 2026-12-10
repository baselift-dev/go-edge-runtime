const base = "/s3/" + Deno.env.get("S3_BUCKET");
const root = base + "/contract";
// Sync API operations are allowed during module initialization by native.
Deno.mkdirSync(root, { recursive: true });
Deno.writeTextFileSync(root + "/init.txt", "initialized");
const initialized = Deno.readTextFileSync(root + "/init.txt");
const benchmarkData = Uint8Array.from({ length: 8192 }, (_, i) => i % 251);
Deno.writeFileSync(root + "/bench.bin", benchmarkData);
Deno.readFileSync(root + "/bench.bin");
const initNodeFS = await import("node:fs");
const initHandle = await initNodeFS.promises.open(root + "/init.txt", "r");
const initStat = initNodeFS.fstatSync(initHandle.fd);
const initBigStat = initNodeFS.fstatSync(initHandle.fd, { bigint: true });
const initializedNodeStat = {
  size: initStat.size,
  file: initStat.isFile(),
  proto: initStat.constructor.name,
  bigSize: String(initBigStat.size),
  bigType: typeof initBigStat.size,
  bigProto: initBigStat.constructor.name,
};
await initHandle.close();
const encode = new TextEncoder();
// Native schedules handle-drop tasks asynchronously. Yield before checking the
// final object so its filesystem barrier can observe the registered upload.
const settle = () => new Promise((r) => setTimeout(r, 10));
const error = async (fn) => {
  try {
    await fn();
    return { name: null };
  } catch (e) {
    return { name: e.name };
  }
};
Deno.serve(async (req) => {
  const url = new URL(req.url);
  const test = url.searchParams.get("case") ?? "basic";
  try {
    if (test === "bench-read") {
      return new Response(await Deno.readFile(root + "/bench.bin"));
    }
    if (test === "file-fetch") {
      const url = "file://" + root + "/init.txt";
      const response = await fetch(url), clone = response.clone();
      let immutable;
      try {
        response.headers.set("x-probe", "1");
      } catch (e) {
        immutable = e.name;
      }
      return Response.json({
        status: response.status,
        type: response.type,
        url: response.url === url,
        headers: [...response.headers],
        immutable,
        text: await response.text(),
        clone: await clone.text(),
        missing: await error(() =>
          fetch("file://" + root + "/missing-fetch-file")
        ),
      });
    }
    if (test === "node-stat-sync-init") {
      return Response.json(initializedNodeStat);
    }
    if (test === "basic") {
      await Deno.writeTextFile(root + "/hello.txt", "hello 世界");
      const text = await Deno.readTextFile(root + "/hello.txt");
      const stat = await Deno.stat(root + "/hello.txt");
      return Response.json({
        initialized,
        text,
        size: stat.size,
        isFile: stat.isFile,
        mtime: stat.mtime instanceof Date,
        mode: stat.mode,
      });
    }
    if (test === "large-delete") {
      const prefix = root + "/large-delete-" + crypto.randomUUID();
      const count = 1001;
      // Keep creation sequential so the probe exercises the provider's
      // DeleteObjects limit rather than an unrelated connection/concurrency
      // limit in the native S3 bridge.
      for (let i = 0; i < count; i++) {
        await Deno.writeTextFile(prefix + "/object-" + i, "x");
      }
      let removeError = null;
      try {
        await Deno.remove(prefix, { recursive: true });
      } catch (e) {
        removeError = { name: e.name, message: e.message };
      }
      const remaining = [];
      try {
        for await (const entry of Deno.readDir(prefix)) remaining.push(entry.name);
      } catch (e) {
        if (e.name !== "NotFound") throw e;
      }
      return Response.json({ count, removeError, remaining: remaining.length });
    }
    if (test === "directory") {
      await Deno.mkdir(root + "/tree/sub", { recursive: true });
      await Deno.writeTextFile(root + "/tree/a.txt", "a");
      await Deno.writeTextFile(root + "/tree/sub/b.txt", "b");
      const list = [];
      for await (const entry of Deno.readDir(root + "/tree")) list.push(entry);
      const info = await Deno.stat(root + "/tree");
      await Deno.remove(root + "/tree", { recursive: true });
      const after = [];
      for await (const entry of Deno.readDir(root + "/tree")) after.push(entry);
      return Response.json({
        list,
        isDirectory: info.isDirectory,
        size: info.size,
        mtime: info.mtime,
        after,
      });
    }
    if (test === "copy") {
      await Deno.writeTextFile(root + "/source space.txt", "copy-data");
      await Deno.copyFile(root + "/source space.txt", root + "/copy-世界.txt");
      const text = await Deno.readTextFile(root + "/copy-世界.txt");
      await Deno.remove(root + "/copy-世界.txt");
      return Response.json({
        text,
        removed: await error(() => Deno.readFile(root + "/copy-世界.txt")),
        missing: await error(() =>
          Deno.copyFile(root + "/absent", root + "/absent-copy")
        ),
      });
    }
    if (test === "handle") {
      await Deno.remove(root + "/handle", { recursive: true });
      try {
        await Deno.remove(root + "/handle");
      } catch {}
      const f = await Deno.open(root + "/handle", {
        write: true,
        createNew: true,
      });
      await f.write(encode.encode("hello"));
      await f.sync();
      const before = await error(() => Deno.stat(root + "/handle"));
      f.close();
      await settle();
      const text = await Deno.readTextFile(root + "/handle");
      const r = await Deno.open(root + "/handle", { read: true });
      const buffer = new Uint8Array(2);
      const first = await r.read(buffer);
      const firstText = new TextDecoder().decode(buffer);
      const second = await r.read(new Uint8Array(16));
      const eof = await r.read(new Uint8Array(1));
      const unsupported = await error(() => r.seek(0, 0));
      r.close();
      return Response.json({
        before,
        text,
        first,
        firstText,
        second,
        eof,
        unsupported,
        exclusive: await error(() =>
          Deno.open(root + "/handle", { write: true, createNew: true })
        ),
      });
    }
    if (test === "dispose") {
      const path = root + "/dispose-" + crypto.randomUUID();
      let closed;
      {
        using file = await Deno.create(path);
        await file.write(encode.encode("disposed"));
        closed = file;
      }
      await settle();
      const text = await Deno.readTextFile(path);
      const doubleDispose = await error(() => closed[Symbol.dispose]());
      const readAfter = await error(() => closed.read(new Uint8Array(1)));
      const zeroReadAfter = await error(() => closed.read(new Uint8Array(0)));
      const writeAfter = await error(() => closed.write(encode.encode("x")));
      const closeAfter = await error(() => closed.close());
      const file = await Deno.open(path);
      let terminal;
      try {
        terminal = file.isTerminal();
      } catch (e) {
        terminal = { name: e.name };
      }
      const raw = await error(() => file.setRaw(true));
      file.close();
      await Deno.remove(path);
      return Response.json({
        text,
        doubleDispose,
        readAfter,
        zeroReadAfter,
        writeAfter,
        closeAfter,
        terminal,
        raw,
      });
    }
    if (test === "multipart") {
      const size = Number(
        url.searchParams.get("bytes") ?? (6 * 1024 * 1024 + 19),
      );
      let offset = 0;
      const stream = new ReadableStream({
        pull(controller) {
          if (offset === size) {
            controller.close();
            return;
          }
          const n = Math.min(65536, size - offset);
          const data = Uint8Array.from(
            { length: n },
            (_, i) => (offset + i) % 251,
          );
          offset += n;
          controller.enqueue(data);
        },
      });
      await Deno.writeFile(root + "/multipart", stream);
      await settle();
      const data = await Deno.readFile(root + "/multipart");
      let valid = data.length === size;
      for (let i = 0; i < data.length; i++) {
        if (data[i] !== i % 251) {
          valid = false;
          break;
        }
      }
      return Response.json({ size: data.length, valid });
    }
    if (test === "stream") {
      const f = await Deno.create(root + "/stream");
      const writer = f.writable.getWriter();
      await writer.write(encode.encode("hello "));
      await writer.write(encode.encode("stream"));
      await writer.close();
      await settle();
      const reader = await Deno.open(root + "/stream");
      return Response.json({
        text: await new Response(reader.readable).text(),
      });
    }
    if (test === "node") {
      const fs = await import("node:fs/promises");
      await fs.writeFile(root + "/node", "node-data");
      await settle();
      const text = await fs.readFile(root + "/node", "utf8");
      const info = await fs.stat(root + "/node");
      await fs.unlink(root + "/node");
      return Response.json({ text, size: info.size, isFile: info.isFile() });
    }
    if (test === "node-handle") {
      const fs = await import("node:fs/promises");
      const h = await fs.open(root + "/node-handle", "w");
      const a = await h.write(encode.encode("handle"));
      await h.close();
      await settle();
      const r = await fs.open(root + "/node-handle", "r"),
        buffer = new Uint8Array(16);
      const b = await r.read(buffer, 0, 16, null);
      await r.close();
      return Response.json({
        written: a.bytesWritten,
        read: b.bytesRead,
        text: new TextDecoder().decode(buffer.subarray(0, b.bytesRead)),
      });
    }
    if (test === "node-handle-extra") {
      const stage = (name) => {
        if (url.searchParams.has("debug")) {
          console.log("S3 handle stage: " + name);
        }
      };
      stage("start");
      const fs = await import("node:fs");
      const h = await fs.promises.open(root + "/node-handle-extra", "w");
      stage("opened writer");
      const methods = [
        "read",
        "readFile",
        "write",
        "writeFile",
        "stat",
        "readv",
        "writev",
        "close",
      ].map((k) => typeof h[k]);
      await h.writeFile("file-handle");
      stage("wrote");
      await h.close();
      await settle();
      stage("closed writer");
      const r = await fs.promises.open(root + "/node-handle-extra", "r");
      stage("opened reader");
      const describe = (s) => ({
        size: String(s.size),
        sizeType: typeof s.size,
        proto: s.constructor.name,
        instance: s instanceof fs.Stats,
        file: s.isFile(),
        directory: s.isDirectory(),
        atime: s.atime,
        ctime: s.ctime,
        birthtime: s.birthtime,
        atimeMs: s.atimeMs,
        mtimeType: typeof s.mtimeMs,
        mtimeDate: s.mtime instanceof Date,
        ns: typeof s.mtimeNs,
        nsValid: typeof s.mtimeNs === "bigint"
          ? s.mtimeNs === s.mtimeMs * 1000000n
          : null,
      });
      const stat = describe(await r.stat());
      stage("stat");
      const big = describe(await r.stat({ bigint: true }));
      stage("big stat");
      const callback = describe(
        await new Promise((resolve, reject) =>
          fs.fstat(r.fd, (e, s) => e ? reject(e) : resolve(s))
        ),
      );
      stage("callback stat");
      // Native may deadlock when sync S3 operations reuse an HTTP connection
      // driven by the blocked worker thread. Keep this diagnostic opt-in;
      // the positive sync contract is checked during module initialization.
      let sync;
      if (url.searchParams.has("sync")) {
        sync = describe(fs.fstatSync(r.fd));
        stage("sync stat");
      }
      const text = await r.readFile("utf8");
      stage("read file");
      const closeResult = await r.close();
      const closed = await error(() => r.stat());
      const doubleClose = await error(() => r.close());
      return Response.json({
        methods,
        stat,
        big,
        callback,
        sync,
        text,
        closeResult,
        closed,
        doubleClose,
      });
    }
    if (test === "node-descriptor") {
      const fs = await import("node:fs");
      const { promisify } = await import("node:util");
      const open = promisify(fs.open),
        write = promisify(fs.write),
        read = promisify(fs.read),
        close = promisify(fs.close);
      const fd = await open(root + "/node-fd", "w");
      await write(fd, encode.encode("descriptor"), 0, 10, null);
      await close(fd);
      await settle();
      const rd = await open(root + "/node-fd", "r"),
        buffer = new Uint8Array(16);
      const count = await new Promise((resolve, reject) =>
        fs.read(rd, buffer, 0, 16, null, (e, n) => e ? reject(e) : resolve(n))
      );
      await close(rd);
      return Response.json({
        read: count,
        text: new TextDecoder().decode(buffer.subarray(0, count)),
      });
    }
    if (test === "node-stream") {
      const fs = await import("node:fs");
      const { finished } = await import("node:stream/promises");
      const out = fs.createWriteStream(root + "/node-stream");
      out.end("node stream");
      await finished(out);
      await settle();
      const input = fs.createReadStream(root + "/node-stream", {
        encoding: "utf8",
      });
      let text = "";
      for await (const part of input) text += part;
      return Response.json({ text });
    }
    if (test === "errors") {
      return Response.json({
        rootOpen: await error(() => Deno.open(base)),
        missing: await error(() => Deno.readFile(root + "/missing")),
        mkdirParent: await error(() => Deno.mkdir(root + "/unknown/child")),
        realPath: await error(() => Deno.realPath(root)),
        syncCallback: await error(() =>
          Deno.readTextFileSync(root + "/init.txt")
        ),
      });
    }
    return new Response("unknown case", { status: 400 });
  } catch (e) {
    return Response.json({ name: e.name, message: e.message, stack: e.stack }, {
      status: 500,
    });
  }
});
