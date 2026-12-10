const listener = Deno.listen({ port: 8080 });
for await (const conn of listener) {
  (async () => { for await (const event of Deno.serveHttp(conn)) await event.respondWith(new Response("legacy:" + new URL(event.request.url).pathname)); })();
}
