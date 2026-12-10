import ms from "npm:ms@2.1.3";
Deno.serve(() => Response.json({ duration:ms("2h") }));
