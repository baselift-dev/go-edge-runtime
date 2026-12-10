Deno.serve(() => {
  let setError;
  try { Deno.env.set("NEW_VALUE","new"); } catch (error) { setError = error.name; }
  Deno.env.delete("ALLOWED_VALUE");
  return Response.json({ setError, allowed:Deno.env.get("ALLOWED_VALUE"), newValue:Deno.env.get("NEW_VALUE") ?? null });
});
