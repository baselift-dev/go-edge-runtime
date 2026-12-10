Deno.serve(async () => {
  try {
    const response = await fetch("http://module-controls-echo:8080/value");
    return Response.json({ status: response.status, body: await response.text() });
  } catch (error) {
    return Response.json({ name: error.name, message: error.message }, {
      status: 500,
    });
  }
});
