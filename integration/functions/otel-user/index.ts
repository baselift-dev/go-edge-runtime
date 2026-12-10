Deno.serve(async request => {
  const api = globalThis[Symbol.for('opentelemetry.js.api.1')];
  const result = {global:!!api, version:api?.version, trace:typeof api?.trace?.getTracer, context:typeof api?.context?.active, metrics:typeof api?.metrics?.getMeter};
  const active = api?.context?.active();
  const tracer = api?.trace?.getTracer('parity-fixture', '1.0.0');
  if (tracer) {
    await tracer.startActiveSpan('parity.custom', async span => {
      span.setAttribute('parity.case', new URL(request.url).pathname);
      span.addEvent('parity.event', {detail:'synthetic'});
      await new Promise(resolve => setTimeout(resolve, 5));
      result.contextPreserved = api.context.active() !== active;
      result.spanContext = span.spanContext();
      console.log('OTEL_FIXTURE_LOG');
      span.end();
    });
  } else console.log('OTEL_FIXTURE_LOG');
  if (api?.metrics) {
    const meter = api.metrics.getMeter('parity-fixture', '1.0.0');
    meter.createCounter('parity.requests').add(1,{kind:'synthetic'});
    meter.createHistogram('parity.duration',{unit:'ms'}).record(5);
  }
  return Response.json(result);
});
