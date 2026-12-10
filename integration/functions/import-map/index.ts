import { value } from "@local/value.ts";
Deno.serve(() => new Response(value));
