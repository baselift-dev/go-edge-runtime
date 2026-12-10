Deno.serve(async () => {
  const relative = await Deno.readTextFile("asset.txt");
  const absolute = await Deno.readTextFile(
    new URL("asset.txt", import.meta.url),
  );
  const fetched = await (await fetch(new URL("asset.txt", import.meta.url)))
    .text();
  const binary = [...await Deno.readFile("nested/data.bin")];
  let source;
  try {
    await Deno.readTextFile(new URL("index.ts", import.meta.url));
    source = "allowed";
  } catch (e) {
    source = e.name;
  }
  return Response.json({ relative, absolute, fetched, binary, source });
});
