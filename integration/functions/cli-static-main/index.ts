Deno.serve(async request => {
  if (new URL(request.url).pathname === '/health') return new Response('cli-extra-ready');
  const worker = await EdgeRuntime.userWorkers.create({servicePath:'/app/functions/cli-static-user',staticPatterns:['/app/functions/cli-static-user/local.txt']});
  const input = new Request('http://user.test/');
  EdgeRuntime.applySupabaseTag(request,input);
  return await worker.fetch(input);
});
