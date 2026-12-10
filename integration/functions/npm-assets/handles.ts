import "npm:ms@2.1.3";
const asset = new URL("package.json", import.meta.resolve("npm:ms@2.1.3"));
const decode = (b) => new TextDecoder().decode(b);
async function observe(fn) {
  try {
    return { ok: true, value: (await fn()) ?? null };
  } catch (e) {
    return { ok: false, name: e.name, message: e.message };
  }
}
Deno.serve(async (req) => {
  const common = new URL(req.url).searchParams.has("common");
  const out = {};
  out.open = await observe(async () => {
    const f = await Deno.open(asset, {
      write: true,
      truncate: true,
      create: true,
    });
    try {
      const b = new Uint8Array(10);
      const read = await f.read(b);
      const start = f.seekSync(0, 0);
      const sync = f.readSync(b);
      const end = await f.seek(0, 2);
      const edge = {};
      if (!common) {
        await f.seek(-3, 1);
        const tail = new Uint8Array(3);
        await f.read(tail);
        edge.tail = decode(tail);
        edge.eof = await f.read(b);
      }
      const errors = {};
      for (
        const [name, args] of Object.entries({
          stat: [],
          statSync: [],
          write: [b],
          writeSync: [b],
          sync: [],
          syncSync: [],
          syncData: [],
          syncDataSync: [],
          truncate: [0],
          truncateSync: [0],
          lock: [],
          lockSync: [],
          unlock: [],
          unlockSync: [],
          utime: [0, 0],
          utimeSync: [0, 0],
        })
      ) errors[name] = await observe(() => f[name](...args));
      return { read, start, sync, head: decode(b), end, ...edge, errors };
    } finally {
      f.close();
      out.closed = await observe(() => f.read(new Uint8Array(1)));
    }
  });
  out.stream = await observe(async () => {
    const f = await Deno.open(asset);
    const reader = f.readable.getReader();
    const first = await reader.read();
    await reader.cancel();
    return {
      name: JSON.parse(decode(first.value)).name,
      closed: await observe(() => f.close()),
    };
  });
  out.dispose = await observe(async () => {
    const f = await Deno.open(asset);
    f[Symbol.dispose]();
    f[Symbol.dispose]();
    return await observe(() => f.close());
  });
  return Response.json(out);
});
