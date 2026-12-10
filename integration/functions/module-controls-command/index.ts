Deno.serve(async () => {
  try {
    const output = await new Deno.Command("/bin/echo", {
      args: ["command-value"],
    }).output();
    return new Response(new TextDecoder().decode(output.stdout));
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, {
      status: 500,
    });
  }
});
