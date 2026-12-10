const started = performance.now();
const log = (event, reason) => console.log('SOFT_EVENT ' + JSON.stringify({
  event, reason, elapsed: Math.round(performance.now() - started),
}));
let blockEarlyDrop = false;
addEventListener('beforeunload', event => {
  log('beforeunload', event.detail?.reason);
  if (blockEarlyDrop && event.detail?.reason === 'early_drop') while (true) {}
});
addEventListener('drain', () => log('drain'));
addEventListener('unload', () => log('unload'));
Deno.serve(request => {
  const mode = new URL(request.url).pathname.slice(1);
  blockEarlyDrop = mode === 'early-block';
  EdgeRuntime.waitUntil(new Promise(resolve => setTimeout(() => {
    log('completed');
    resolve();
  }, mode === 'hard' ? 5000 : mode === 'hard-tail' ? 3100 : 2100)));
  return new Response('started');
});
