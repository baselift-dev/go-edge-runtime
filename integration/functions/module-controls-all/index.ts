Deno.serve(async () => {
  const result: Record<string, unknown> = {};
  try {
    result.read = await Deno.readTextFile("/etc/hostname");
  } catch (error) {
    result.read = { name: error.name, message: error.message };
  }
  try {
    result.env = Deno.env.get("PATH") ?? null;
  } catch (error) {
    result.env = { name: error.name, message: error.message };
  }
  try {
    result.sys = Deno.systemMemoryInfo().total > 0;
  } catch (error) {
    result.sys = { name: error.name, message: error.message };
  }
  return Response.json(result);
});
