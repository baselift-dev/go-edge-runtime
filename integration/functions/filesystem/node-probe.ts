import { Buffer } from "node:buffer";
import fs, * as named from "node:fs";
import promises from "node:fs/promises";
import { createRequire } from "node:module";
import { promisify } from "node:util";
import { finished } from "node:stream/promises";
const cjs = createRequire(import.meta.url)("fs");
Deno.serve(async (req) => {
  const scenario = new URL(req.url).searchParams.get("scenario") ?? "blocklist";
  const result = {};
  const probe = async (name, fn) => {
    try {
      result[name] = await fn() ?? "ok";
    } catch (e) {
      result[name] = { name: e.name, code: e.code, message: e.message };
    }
  };
  if (scenario === "routes") {
    for (const [name, api] of Object.entries({ default: fs, named, cjs })) {
      await promisify(api.writeFile)("/tmp/" + name, "node-" + name);
      result[name] = await promisify(api.readFile)("/tmp/" + name, "utf8");
      result[name + "-shared"] = await Deno.readTextFile("/tmp/" + name);
      await probe(
        name + "-source",
        () =>
          promisify(api.readFile)(
            new URL("./node-probe.ts", import.meta.url),
            "utf8",
          ),
      );
    }
    result.static = await promises.readFile("asset.txt", "utf8");
  } else if (scenario === "handles") {
    const h = await promises.open(
      "/tmp/handle",
      fs.constants.O_CREAT | fs.constants.O_RDWR,
    );
    const first = await h.write(Buffer.from("hello"), 0, 5, 0);
    const buf = Buffer.alloc(5);
    const read = await h.read(buf, 0, 5, 0);
    result.first = first.bytesWritten;
    result.read = [read.bytesRead, buf.toString()];
    await probe("limit", () => h.write(Buffer.alloc(12), 0, 12, null));
    result.size = (await h.stat()).size;
    await h.close();
    await promises.unlink("/tmp/handle");
    await promises.writeFile("/tmp/next", Buffer.alloc(16));
    result.recovered = (await promises.stat("/tmp/next")).size;
  } else if (scenario === "stream") {
    const w = fs.createWriteStream("/tmp/stream");
    w.end(Buffer.from("12345678"));
    await finished(w);
    const chunks = [];
    for await (const b of fs.createReadStream("/tmp/stream")) chunks.push(b);
    result.roundtrip = Buffer.concat(chunks).toString();
    await probe("limit", async () => {
      const w = fs.createWriteStream("/tmp/stream2");
      w.end(Buffer.alloc(9));
      await finished(w);
    });
    await promises.rm("/tmp/stream");
    await promises.writeFile("/tmp/next", Buffer.alloc(8));
    result.recovered = (await promises.stat("/tmp/next")).size;
  } else if (scenario === "copy") {
    await promises.writeFile("/tmp/source", "12345678");
    for (const name of ["cp", "copyFile"]) {
      await probe(name, () => promises[name]("/tmp/source", "/tmp/" + name));
    }
    await probe(
      "after-copy",
      () => promises.writeFile("/tmp/after", "12345678"),
    );
    result.content = await promises.readFile("/tmp/cp", "utf8");
    await probe("lutimes", () => promises.lutimes("/tmp/source", 0, 0));
    result.time = (await promises.stat("/tmp/source")).mtime.valueOf();
    await probe("lchown", () => promises.lchown("/tmp/source", 0, 0));
  } else {
    for (const [name, api] of Object.entries({ default: fs, named, cjs })) {
      await probe(
        name + "-write",
        () => api.writeFileSync("/tmp/probe", "hello"),
      );
      await probe(name + "-read", () => api.readFileSync("/tmp/probe", "utf8"));
      await probe(name + "-stat", () => api.statSync("/tmp/probe").isFile());
    }
    for (
      const name of [
        "rename",
        "link",
        "symlink",
        "chmod",
        "chown",
        "utimes",
        "truncate",
      ]
    ) {
      const args = {
        rename: ["/tmp/probe", "/tmp/other"],
        link: ["/tmp/probe", "/tmp/other"],
        symlink: ["/tmp/probe", "/tmp/other"],
        chmod: ["/tmp/probe", 0o600],
        chown: ["/tmp/probe", 0, 0],
        utimes: ["/tmp/probe", 0, 0],
        truncate: ["/tmp/probe", 0],
      };
      await probe(name, () => promises[name](...args[name]));
    }
  }
  return Response.json(result);
});
