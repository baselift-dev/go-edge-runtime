Deno.serve((request: Request) => {
  const mode = new URL(request.url).pathname.slice(1);
  if (mode === "health") return new Response("ready");
  if (mode === "api") return Response.json({exitType: typeof Deno.exit, ownsExit: Object.hasOwn(Deno, "exit")});
  setTimeout(() => {
    switch (mode) {
      case "exit-zero": Deno.exit(0); break;
      case "exit-seven": Deno.exit(7); break;
      case "terminate": EdgeRuntime.scheduleTermination(); break;
      case "throw": throw new Error("MAIN_EXIT_PROBE");
      case "reject": Promise.reject(new Error("MAIN_EXIT_PROBE")); break;
    }
  }, 50);
  return new Response("triggered");
});
