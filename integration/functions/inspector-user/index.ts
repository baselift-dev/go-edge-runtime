import {value} from "./dependency.ts";
Deno.serve(() => {
  const response = value + ":response";
  return new Response(response);
});
