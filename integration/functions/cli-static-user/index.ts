Deno.serve(async () => Response.json({
  global: await Deno.readTextFile(new URL('./global.txt', import.meta.url)),
  local: await Deno.readTextFile(new URL('./local.txt', import.meta.url)),
}));
