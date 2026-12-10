// Make simultaneous create calls overlap during module evaluation in both engines.
await new Promise(resolve => setTimeout(resolve, 200));
let counter = 0;
Deno.serve(() => Response.json({counter: ++counter}));
