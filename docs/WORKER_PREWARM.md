# User worker prewarming

Native creates a user worker as an in-process isolate. A Go user worker is a
separate engine process: exec, V8 platform setup and the engine's bootstrap
take about 35 ms before the process reads its bootstrap input, which made a
cold create plus first request about 56 ms against native's 29 ms.

The runtime therefore keeps a small number of standby processes. A standby is
started with the exact preparation of a real worker (private directory, cached
executable, worker UID, resource meter) and blocks reading its bootstrap input.
No application module is loaded before that input arrives, so a standby has no
application-visible state and is not listed, counted, retired or reported in
events. A create whose options are identical to the standby's adopts it,
writes the prepared input and waits for boot as usual.

- **Identity**: the complete JSON form of the worker options. Memory limits are
  fixed when the engine starts and everything else travels in the input, so
  any difference starts a fresh process.
- **Freshness**: adoption repeats the compiled-cache validation of a cache hit.
  An edited source, package or Deno configuration discards the standby.
- **Eligibility**: only workers that run a cached standalone executable. ESZIP,
  inline code, custom permissions, tmpfs, S3, static patterns, inspector,
  CommonJS fallback and module-cache bypasses always start fresh.
- **When**: a standby is started after the second create of the same options
  within five minutes, and again after each adoption. A standby unused for
  five minutes exits.
- **Slots**: `GO_EDGE_PREWARM_WORKERS` (default 2, 0 disables, maximum 64). A
  full set of slots is only replaced after a standby has gone unused for
  30 seconds, so more recreated services than slots do not churn processes.
- **Pressure**: no standby starts above 60% of the container memory limit or
  under PID pressure. Memory or PID relief and shutdown release every standby
  before touching workers.

One observable difference remains: `performance.now()` counts from engine
process start, so in an adopted worker it includes the time the standby waited.
Relative measurements and `performance.timeOrigin + performance.now()` are
unaffected.

`/_internal/metric` reports `prewarmedWorkers`, `prewarmLaunches`,
`prewarmHits` and `prewarmDiscards`. Tests: `internal/runtime/standby_test.go`.
