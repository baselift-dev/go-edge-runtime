export async function handle(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === '/health') return new Response('network-ready');
  if (url.pathname === '/slow') {
    await new Promise(resolve => setTimeout(resolve, Number(url.searchParams.get('ms') ?? 2000)));
    return new Response('slow-finished');
  }
  if (url.pathname === '/stream') {
    const chunks = Math.min(64, Math.max(1, Number(url.searchParams.get('chunks') ?? 8)));
    const delay = Math.min(500, Math.max(0, Number(url.searchParams.get('delay') ?? 20)));
    let index = 0;
    const stream = new ReadableStream({
      async pull(controller) {
        if (index >= chunks) {
          controller.close();
          return;
        }
        if (delay) await new Promise(resolve => setTimeout(resolve, delay));
        controller.enqueue(new Uint8Array(8192).fill(65 + (index++ % 26)));
      },
    });
    return new Response(stream, { headers: { 'content-type': 'application/octet-stream' } });
  }
  if (url.pathname === '/ws') {
    const { socket, response } = Deno.upgradeWebSocket(request);
    socket.onmessage = event => socket.send(event.data);
    return response;
  }
  return Response.json({ url: request.url, method: request.method, body: await request.text(), header: request.headers.get('x-test') });
}
