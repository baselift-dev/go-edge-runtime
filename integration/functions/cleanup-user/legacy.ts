const listener = Deno.listen({port: 8080});
for await (const connection of listener) {
  (async () => {
    for await (const event of Deno.serveHttp(connection)) {
      await event.respondWith(Response.json({completed: false}));
    }
  })();
}
