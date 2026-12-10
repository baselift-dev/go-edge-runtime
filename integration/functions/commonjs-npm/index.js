const isEven = require("is-even");

Deno.serve(() => Response.json({even: isEven(100), odd: isEven(101)}));
