import { inspect } from '../inspect.ts';
const boot = inspect();
Deno.serve(() => Response.json({boot, request:inspect()}));
