console.log('OTEL_EVENT_NAMESPACE', JSON.stringify({tracer:typeof EdgeRuntime.builtinTracer,enterSpan:typeof EdgeRuntime.enterSpan,tracing:EdgeRuntime.TRACING_ENABLED,metrics:EdgeRuntime.METRICS_ENABLED}));
for await (const event of new EventManager()) {
  if(event.event_type==='Log')console.log('OTEL_EVENT_LOG',JSON.stringify(event));
}
