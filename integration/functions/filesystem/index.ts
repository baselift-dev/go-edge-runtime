import * as fs from "node:fs/promises";
Deno.serve(async (req: Request) => {
  const url = new URL(req.url), op = url.pathname.split("/")[2];
  const errorOf = async (f: () => unknown) => {
    try {
      return await f();
    } catch (e) {
      return { name: e.name, message: e.message };
    }
  };
  if (op === "static") {
    return Response.json({
      cwd: Deno.cwd(),
      relative: await errorOf(() => Deno.readTextFile("asset.txt")),
      url: await errorOf(() =>
        Deno.readTextFile(new URL("./asset.txt", import.meta.url))
      ),
      source: await errorOf(() =>
        Deno.readTextFile(new URL("./index.ts", import.meta.url))
      ),
      stat: await errorOf(() =>
        Deno.stat(new URL("./asset.txt", import.meta.url))
      ),
      open: await errorOf(async () => {
        const f = await Deno.open(new URL("./asset.txt", import.meta.url));
        f.close();
        return "ok";
      }),
    });
  }
  if (op === "paths") {
    const dir = await Deno.makeTempDir({ dir: "/tmp", prefix: "parity-" });
    await Deno.writeTextFile(dir + "/file.txt", "hello");
    const real = await Deno.realPath(dir + "/file.txt");
    const names = [];
    for await (const e of Deno.readDir(dir)) names.push(e.name);
    await Deno.remove(dir, { recursive: true });
    return Response.json({
      virtual: dir.startsWith("/tmp/parity-"),
      realVirtual: real.startsWith("/tmp/parity-"),
      names,
    });
  }
  if (op === "quota") {
    const results = [];
    for (
      const [file, data] of [["a", "12345678"], ["b", "12345678"], [
        "c",
        "12345678",
      ]]
    ) {
      results.push(
        await errorOf(async () => {
          await Deno.writeTextFile("/tmp/" + file, data);
          return "ok";
        }),
      );
    }
    await Deno.remove("/tmp/a");
    results.push(
      await errorOf(async () => {
        await Deno.writeTextFile("/tmp/c", "12345678");
        return "ok";
      }),
    );
    return Response.json(results);
  }
  if (op === "node-tmp") {
    await fs.writeFile("/tmp/node.txt", "node-tmp");
    const result = await Deno.readTextFile("/tmp/node.txt");
    await fs.unlink("/tmp/node.txt");
    return new Response(result);
  }
  if (op === "stream-quota") {
    const file = await Deno.open("/tmp/stream", { create: true, write: true });
    const writer = file.writable.getWriter();
    await writer.write(new TextEncoder().encode("12345678"));
    let limited = false;
    try {
      await writer.write(new Uint8Array(9));
    } catch (e) {
      limited = e.message.includes("filesystem quota exceeded");
    }
    await writer.abort();
    await Deno.remove("/tmp/stream");
    await Deno.writeFile("/tmp/next", new Uint8Array(16));
    return Response.json({
      limited,
      size: (await Deno.stat("/tmp/next")).size,
    });
  }
  if (op === "handle-quota") {
    const file = await Deno.open("/tmp/stream", { create: true, write: true });

    await file.write(new TextEncoder().encode("12345678"));
    let limited = false;
    try {
      await file.write(new Uint8Array(9));
    } catch (e) {
      limited = e.message.includes("filesystem quota exceeded");
    }
    file.close();
    await Deno.remove("/tmp/stream");
    await Deno.writeFile("/tmp/next", new Uint8Array(16));
    return Response.json({
      limited,
      size: (await Deno.stat("/tmp/next")).size,
    });
  }
  return new Response("unknown", { status: 404 });
});
