Deno.serve((request: Request) => {
  const delay = Math.min(10000, Math.max(0, Number(new URL(request.url).searchParams.get("delay") ?? 200)));
  EdgeRuntime.waitUntil((async () => {
    await new Promise((resolve) => setTimeout(resolve, delay));
    console.log("BACKGROUND_FINISHED");
  })());
  return new Response("started");
});
