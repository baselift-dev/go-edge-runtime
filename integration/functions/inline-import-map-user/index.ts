import value from "alias-from-inline-map";

Deno.serve(() => new Response(value));
