const reasons = new Set<string>();
addEventListener("beforeunload", (event: CustomEvent) => reasons.add(event.detail.reason));
let retained: Uint8Array;
Deno.serve(async (request: Request) => {
  const mode = new URL(request.url).searchParams.get("mode");
  if (mode === "wall_clock") await new Promise((resolve) => setTimeout(resolve, 650));
  if (mode === "cpu") {
    const end = performance.now() + 400;
    while (performance.now() < end) Math.sqrt(Math.random());
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (mode === "memory") {
    retained = new Uint8Array(32 * 1024 * 1024);
    retained.fill(1);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  return Response.json({triggered: reasons.has(mode!), mode});
});
