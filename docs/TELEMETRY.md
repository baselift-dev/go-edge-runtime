# OpenTelemetry compatibility

Go owns OTLP HTTP transport, bounded queues, batch export and metric aggregation.
The independent Deno engine provides the JavaScript OpenTelemetry API, asynchronous
context and request/fetch instrumentation. The API facade is adapted from the
pinned native source's Deno telemetry module; licenses and changes are recorded in
[TELEMETRY_NOTICE.md](../internal/engine/TELEMETRY_NOTICE.md). No Supabase Rust
runtime or native telemetry exporter runs behind Go.

## Configuration

Set exporter variables on the Go process/container:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318 \
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf \
OTEL_SERVICE_NAME=edge-functions \
  edge-runtime start --main-service ./functions/main --enable-otel=main,event
```

`--enable-otel` alone selects main and event workers. `--otel-console` accepts
`ignore`, `capture`, or `replace`. These switches do not enable user workers;
main code configures each user worker explicitly:

```ts
const worker = await EdgeRuntime.userWorkers.create({
  servicePath: "./functions/hello",
  otelConfig: {
    tracing_enabled: true,
    metrics_enabled: true,
    console: "Replace",
    propagators: ["TraceContext", "Baggage"],
  },
});
```

Fields use snake_case, and enum values in `otelConfig` are case sensitive.
Unknown fields are ignored as native serde does. Telemetry remains disabled by
default. With tracing enabled, existing `@opentelemetry/api` clients can discover
the global version `1.999.999` tracer and context providers. Metrics register a
meter provider independently. Event workers expose `builtinTracer`, `enterSpan`,
`TRACING_ENABLED` and `METRICS_ENABLED`.

The exporter accepts HTTP Protobuf (default) and HTTP JSON. Like the pinned
native runtime, it rejects `grpc`. It reads common and signal-specific endpoints,
headers and timeouts, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, batch
schedule delays, metric export interval and cumulative/delta/lowmemory temporality.
Custom CA and client TLS certificates are loaded by Go. Worker `envVars` do not
configure the exporter or native engine startup. Trusted main/event workers retain
the host environment as required by their existing privilege contract.

## Executed evidence and limits

- `otel-exporter-race.log` records real HTTP retry, shutdown cancellation,
  headers/resource precedence, OTLP hex ID encoding, exact 64-bit values,
  Protobuf decoding and cumulative/delta metric aggregation tests.
- `otel-engine-race.log` records real independent-engine checks for six concurrent
  trace contexts, background span/log flush during shutdown, observable/batch
  callbacks, callback removal and private initializer/credential isolation.
- `telemetry-functional.json` records paired Docker application telemetry
  contracts, including JSON and Protobuf collector payloads. Assertions compare
  provider visibility, W3C parent relationships, custom spans, status attributes,
  native dropped-event behavior, counters/histogram buckets, console Replace and
  main/event flags. Inspect its pass fields and image IDs for the actual outcome;
  the script is not an exhaustive native telemetry suite.

Known differences and remaining work are explicit:

- Native Capture crashes in core.wrapConsole. Go Capture exports and retains
  console output. This fix is recorded as a behavioral difference and is excluded
  from the equivalent-case pass count. Native evidence is preserved in
  `otel-native-flush-baseline.json`; Go observations are in
  `otel-go-initial-baseline.json` and `otel-go-second-baseline.json`.
- Native's separate host exporter emits `v8.mod_evaluate`, `v8.dispatch_load_event`
  and `v8.poll_event_loop` spans even with JavaScript tracing disabled. Go has not
  implemented those engine-internal measurements. The paired suite records their
  count separately; its application telemetry passes do not imply host span parity.
  This separate native host exporter also sends JSON when the application exporter
  is configured for Protobuf; both wire formats are retained in the collector data.
- SDK resource fields identify the actual Go implementation (`deno-go`,
  `go-edge-opentelemetry`). Deno execution name/version and configured service
  attributes are retained. The suite does not equate Rust and Go SDK identities.
- Full HTTP/legacy serving/Node instrumentation, malformed input errors, context
  transitions around create/fetch, collector partial-success handling, retry
  policy/backoff equivalence, all batch settings, observable collection barriers,
  metric instrument conflicts/exemplars and TLS/provider behavior need broader
  native comparison. Queues and cardinality are bounded; their precise overflow
  behavior is not yet native-equivalent. No collector availability or lossless
  export guarantee follows from these tests.

The encoder uses the official generated OTLP schema. Wire-format references are
the [OTLP specification](https://opentelemetry.io/docs/specs/otlp/) and
[exporter configuration specification](https://opentelemetry.io/docs/specs/otel/protocol/exporter/).
HTTP JSON uses hexadecimal trace/span IDs and numeric enums; binary protobuf is
also decoded in the Docker harness with the generated schema.
