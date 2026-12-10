import isEven from "npm:is-even";

Deno.serve(() => Response.json({ even: isEven(4), odd: isEven(3) }));
