const { value } = require("./dependency.js");
Deno.serve(() => new Response(value));
