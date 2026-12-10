import process from "node:process";
Deno.serve(() => Response.json({
  temp: Deno.env.get("TMPDIR"),
  nodeTemp: process.env.TMPDIR,
  v8: Deno.env.get("DENO_V8_FLAGS"),
  preload: process.env.LD_PRELOAD,
}));
