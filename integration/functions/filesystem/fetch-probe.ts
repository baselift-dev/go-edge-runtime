import "npm:ms@2.1.3";
Deno.serve(async () => {
  await Deno.writeTextFile("/tmp/fetch-probe.txt", "temporary-data");
  const packageURL = new URL(
    "package.json",
    import.meta.resolve("npm:ms@2.1.3"),
  );
  const paths = {
    source: import.meta.url,
    static: new URL("asset.txt", import.meta.url).href,
    tmp: "file:///tmp/fetch-probe.txt",
    missing: "file:///tmp/absent-fetch-probe",
    package: packageURL.href,
  };
  const results = {};
  for (const [name, url] of Object.entries(paths)) {
    for (const method of ["GET", "HEAD", "POST"]) {
      try {
        const r = await fetch(url, { method });
        const first = await r.body?.getReader();
        let text = null;
        if (first) {
          const chunk = await first.read();
          text = new TextDecoder().decode(chunk.value);
          await first.cancel();
        }
        results[name + method] = {
          status: r.status,
          statusText: r.statusText,
          url: r.url === url,
          headers: [...r.headers],
          type: r.type,
          body: name === "package" && text ? JSON.parse(text).name : text,
        };
      } catch (e) {
        results[name + method] = { name: e.name, message: e.message };
      }
    }
  }
  const r = await fetch(paths.static + "#fragment"), clone = r.clone();
  let immutable;
  try {
    r.headers.set("x-probe", "1");
  } catch (e) {
    immutable = e.name;
  }
  const before = new AbortController();
  before.abort("before");
  let beforeReason;
  try {
    await fetch(paths.static, { signal: before.signal });
  } catch (e) {
    beforeReason = e;
  }
  const after = new AbortController();
  const aborted = await fetch(paths.static, { signal: after.signal });
  after.abort("after");
  let afterReason;
  try {
    await aborted.text();
  } catch (e) {
    afterReason = e;
  }
  await Deno.writeTextFile("/tmp/empty-fetch-probe", "");
  const empty = await fetch("file:///tmp/empty-fetch-probe");
  const reader = empty.body.getReader({ mode: "byob" });
  const eof = await reader.read(new Uint8Array(2));
  results.metadata = {
    url: r.url === paths.static,
    cloneURL: clone.url === r.url,
    immutable,
    text: await r.text(),
    clone: await clone.text(),
    before: beforeReason,
    after: afterReason,
    empty: eof.done && eof.value.byteLength === 0,
  };
  return Response.json(results);
});
