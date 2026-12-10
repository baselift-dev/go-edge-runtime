import ms from "npm:ms@2.1.3";
import { createRequire } from "node:module";
import fs from "node:fs";
const require = createRequire(import.meta.url);
const entry = import.meta.resolve("npm:ms@2.1.3");
const asset = new URL("package.json", entry);
async function observe(fn) {
  try {
    return { ok: true, value: await fn() };
  } catch (e) {
    return { ok: false, name: e.name };
  }
}
const initialized = {
  read: await observe(() => JSON.parse(Deno.readTextFileSync(asset)).name),
  node: await observe(() => JSON.parse(fs.readFileSync(asset, "utf8")).name),
  stat: await observe(() => Deno.statSync(asset).isFile),
};
Deno.serve(async (req) =>
  Response.json({
    duration: ms("2h"),
    scheme: new URL(entry).protocol,
    initialized,
    read: await observe(async () =>
      JSON.parse(await Deno.readTextFile(asset)).name
    ),
    node: await observe(async () =>
      JSON.parse(await fs.promises.readFile(asset, "utf8")).name
    ),
    stat: await observe(async () => {
      const s = await Deno.stat(asset);
      return { file: s.isFile, size: s.size, mode: s.mode, mtime: s.mtime };
    }),
    fetch: await observe(async () => {
      const r = await fetch(asset);
      return { status: r.status, name: (await r.json()).name };
    }),
    ...(new URL(req.url).searchParams.has("requireprobe")
      ? { require: await observe(() => require("ms/package.json").name) }
      : {}),
  })
);
