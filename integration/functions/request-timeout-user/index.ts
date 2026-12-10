Deno.serve(async (request: Request) => {
  const pathname = new URL(request.url).pathname;
  if (pathname.endsWith("/delay")) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    return new Response("delayed");
  }
  if (pathname.endsWith("/first-stream")) {
    return new Response(new ReadableStream({
      async start(controller) {
        await new Promise((resolve) => setTimeout(resolve, 500));
        controller.enqueue(new TextEncoder().encode("late"));
        controller.close();
      },
    }));
  }
  if (pathname.endsWith("/stream")) {
    return new Response(new ReadableStream({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode("first"));
        await new Promise((resolve) => setTimeout(resolve, 500));
        controller.enqueue(new TextEncoder().encode("late"));
        controller.close();
      },
    }));
  }
  return new Response("ready");
});
