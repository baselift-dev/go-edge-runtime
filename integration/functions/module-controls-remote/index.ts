import value from "http://127.0.0.1:9000/remote-module.ts";

Deno.serve(() => new Response(value));
