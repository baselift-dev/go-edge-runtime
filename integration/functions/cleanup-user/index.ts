let completed = false;
Deno.serve((request) => {
  if (new URL(request.url).pathname === "/background") {
    EdgeRuntime.waitUntil(new Promise(resolve => setTimeout(() => {
      completed = true;
      console.log("CLEANUP_BACKGROUND_COMPLETED");
      resolve();
    }, 3000)));
    return Response.json({started: true});
  }
  return Response.json({completed});
});
