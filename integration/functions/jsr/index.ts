import { join } from "jsr:@std/path@1.0.8";
Deno.serve(() => new Response(join("hello","world")));
