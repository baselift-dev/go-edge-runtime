const runtimeOnly = new URL("runtime-only.json", import.meta.url).href;
Deno.serve(async () => {
  const listed = await import("./listed.json", { with: { type: "json" } });
  const variable = await import(new URL("listed.json", import.meta.url).href, { with: { type: "json" } });
  const remote = await import("http://127.0.0.1:9000/_internal/module-source/declared.js");
  let dynamic;
  try {
    const value = await import(runtimeOnly, { with: { type: "json" } });
    dynamic = { allowed: true, value: value.default.value };
  } catch (error) {
    dynamic = { allowed: false, name: error.name };
  }
  const deny = async (url: string, type?: string) => {
    try { await import(url, type ? { with: { type } } : {}); return "allowed"; }
    catch (error) { return error.name; }
  };
  await Deno.writeTextFile("/tmp/module.json", '{"value":"temporary"}');
  const temp = "file://" + await Deno.realPath("/tmp/module.json");
  const blob = URL.createObjectURL(new Blob(["export default 42"], { type: "application/javascript" }));
  const data = "data:text/javascript," + encodeURIComponent("export default 42");
  const result = { listed: listed.default.value, variable: variable.default.value,
    remote: remote.default, dynamic, original: await deny("file:///app/functions/module-boundary/" + "runtime-only.json", "json"),
    temp: await deny(temp, "json"), blob: await deny(blob), data: (await import(data)).default,
    unknownRemote: await deny("http://127.0.0.1:9000/_internal/module-source/" + "unlisted.js") };
  URL.revokeObjectURL(blob);
  return Response.json(result);
});
