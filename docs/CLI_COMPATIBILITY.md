# CLI compatibility audit

This is a source audit against native commit
`c662d97c2e57c42d1f6a94fb1951ff6c730d8010` (`cli/src/flags.rs`,
`cli/src/main.rs`, `crates/base/src/server.rs`). Runtime observations use the
pinned v1.76.2 Docker image. Accepting a flag is not proof that every behavior
behind it matches native. Full CLI parity remains unfinished.

| Native interface | Go status and evidence boundary |
| --- | --- |
| `start`, `bundle`, `unbundle` | Implemented. ESZIP cross-execution and public extraction/stdout contracts have Docker tests; see [unbundle](UNBUNDLE.md). |
| `--ip`, `-i`, `--port`, `-p`, `EDGE_RUNTIME_PORT` | Implemented; default `0.0.0.0:9000`. |
| `--tls`, `--key`, `--cert`, associated environment variables | Implemented; optional TLS port defaults to 443. Docker covers explicit and implicit port plus real HTTPS. |
| `--main-service`, `--event-worker` | Implemented for source and supported archives. Source discovery includes index.ts/tsx/js/mjs/jsx. |
| `--main-entrypoint`, `--events-entrypoint` | Implemented. Embedded ESZIP key wins over explicit override; source event override and archive precedence have Docker probes. URL/path edge cases remain. |
| `--policy` | All three names accepted. Broader per-request/oneshot CPU, lifetime and retirement equivalence remains required. |
| `--max-parallelism` | Accepted range 1..9998, per service. Default uses affinity and visible cgroup CPU quota (floor, minimum one). Dedicated Docker probes cover 2 and 1.5 CPU allocations. Oneshot fixes capacity to one; forced per-worker/per-request creation may overflow. |
| `--disable-module-cache` | Go reloads graph preparation and bypasses compiled-template reuse. The native CLI exposes a bare switch despite its internal FalseyValueParser; both reject explicit values such as `=false`. |
| `--request-wait-timeout`, `--request-read-timeout`, `--main-worker-request-idle-timeout`, `--user-worker-request-idle-timeout` | Implemented with Go duration bounds. A dedicated Docker matrix covers initial silence, slow headers, slow uploads, delayed response headers and stalled response streams over HTTP/TLS for main and user workers. Native accepts a wider u64 millisecond range; HTTP/2 and WebSocket combinations remain. See [request timeout evidence](REQUEST_TIMEOUTS.md). |
| `--graceful-exit-timeout` | Implemented, default 15 seconds. HTTP and worker drain share a deadline; zero disables waiting. SIGTERM exit 15, SIGINT immediate exit 0, and SIGINT interrupting a SIGTERM drain while preserving exit 15 are covered in real subprocess and Docker tests (`cli-signal-drain.json`: 22/22). |
| `--dispatch-beforeunload-wall-clock-ratio`, `--dispatch-beforeunload-cpu-ratio`, `--dispatch-beforeunload-memory-ratio` | Implemented 0..99, default 90; zero disables. Docker probes verify enabled/disabled alerts. The independent engine now meters isolate CPU and V8 allocations; complete warning/interrupt timing equivalence remains open. |
| `--inspect`, `--inspect-brk`, `--inspect-wait`, `--inspect-main` | Implemented through the independently built Deno inspector engine and Go CDP relay. Supported user graphs must complete a bounded private v5 transcript on an inherited Linux Unix socketpair and close it before Go releases bootstrap stdin or publishes discovery. Socket endpoints cannot be recreated with ordinary `/proc/<pid>/fd` open. For required owner-policy workers, the digest-pinned engine disables dumpability and enables `no_new_privs` before dropping all UIDs/GIDs and groups to 65532, disables dumpability again, verifies zero capabilities and `no_new_privs`, and only then attests; Go independently checks the resulting `/proc` identity. Waiting workers emit their terminal readiness record before the first inspector poll. CommonJS user graphs use the exact pinned patched CLI, whose native inspector flags are cross-checked against the private host configuration before it completes the same attestation channel. Docker tests cover discovery, wait/break, waiting/paused ESM and CommonJS shutdown, main/event selection, user source breakpoints and reconnect. Package-boundary CommonJS `index.js` is an equivalent native/Go case. With Inspector enabled, pinned native v1.76.2 rejects a package whose user-worker `main` is `.cjs`; the same matrix requires exact native 500 and structured BootFailure evidence plus successful Go CDP sessions and responses as a recorded defect/fix difference. Broader resource and session combinations remain open. |
| `--event-worker-exit-timeout` | Parses/stores the value, default 10 seconds and bare flag 0. The audited native server drain path does not consume it. Docker covers bare/zero syntax; this is not an event drain deadline. |
| `--experimental-graceful-exit-keepalive-deadline-ratio` | Implemented for 0..95. Stops accepting new connections and allows requests over existing connections during the configured fraction, then drains active work under the shared exit deadline. See [networking](NETWORKING.md). |
| `start --static` | Repeated patterns are merged into user workers after per-worker `staticPatterns`. Docker reads both global and local assets using asynchronous Deno APIs. Native user `readTextFileSync` is blocklisted. |
| `--tcp-nodelay` | Implemented for accepted public HTTP/TLS sockets; default and bare flag true, optional Boolish value uses `=`. Docker covers syntax, and socket tests inspect the actual OS TCP_NODELAY setting for plain and TLS-wrapped connections. Internal worker connections re-arm TCP_QUICKACK after each read and write (it is not sticky on reused connections), and every framed worker socket (native op and JS streamed-body path) sets TCP_NODELAY. |
| `--request-buffer-size` | Implemented, default 16384 bytes, and applied to Go's main/user forwarding transports. Values 1 and 16384 have paired CLI/request checks. Native accepts zero but then stalls the first request; Go treats zero as its transport default and records the fix. Native's in-memory duplex capacity and Go's HTTP buffers are different mechanisms, so exact backpressure equivalence remains open. |
| `--rate-limit-table-cleanup-interval` | Implemented in seconds, default 60; zero is rejected. Independent ticker removes expired entries without new traffic, and shutdown joins it. Unit race tests verify removal and preservation of live counters; Docker verifies flag acceptance. |
| `--enable-otel`, `--otel-console` | Main/event selection and console modes are implemented with a Go OTLP exporter and independent Deno API facade. Application spans, metrics and logs have dedicated collector probes. Native Capture crashes while Go fixes it; native engine-internal spans and broader exporter behavior remain different. See [telemetry compatibility](TELEMETRY.md). |
| Global `--verbose`, `-v`, `--quiet`, `-q`, `--log-source` | Implemented before/after subcommands. Host filtering and source annotations, unfiltered main/event consoles, and exclusive user event routing passed 16/16 Docker checks (`logging-routing.json`). Native log events include a trailing newline. Exact host text formatting, `RUST_LOG` module/regex filters, and exhaustive clap syntax remain different. |
| `bundle --entrypoint`, `--output`, `--import-map`, `--static`, `--checksum` and checksum environment | Implemented for the supported graph/metadata subset. Full npm/workspace/registry/static-path coverage remains. |
| `bundle --decorator` | Accepts `tc39`, `typescript`, and `typescript_with_metadata`, warns and ignores the deprecated flag as native does. Deno config-based decorator metadata is implemented separately. |
| `bundle --timeout` | Default is unset; positive values bound compilation and downloads. Zero permits a local-only graph with remote/npm resolution disabled. The pinned native image can either complete the same local graph or report a timeout because it polls the operation before its cooperative deadline. Both raw outcomes are retained; cached remote/npm/workspace and exact deadline equivalence remain open. |
| `unbundle --output` | Defaults to `./`; existing directories and file overwrite are supported. Raw source/static/BYONM output and permissions are compared with native. Escaping archive paths are rejected; see [unbundle](UNBUNDLE.md). |
| Main worker loss | Returns process exit 1 for unhandled exceptions, rejected promises and scheduleTermination. Main/event Deno.exit is absent. All five main exit paths passed 10/10 Docker checks. |
| Help/version/error formatting | Identifies Go and its independent engine; native product strings, command ordering, other exit codes and clap diagnostics are not completely reproduced. |

See [CLI Docker results](../reports/cli-functional.json),
[lifecycle results](../reports/lifecycle-functional.json), and the broader
[compatibility checklist](COMPATIBILITY.md). These files record executed cases;
the audit's outstanding rows must not be included in positive pass counts.

The independent Deno 2.1.4 [engine patch and reproducible build](../engine/README.md)
are now part of this repository. The standalone module loader stays sealed;
Supabase's Rust runtime is used only as the comparison baseline. Go aggregates
private loopback inspector targets, maps user source URLs, and skips bootstrap
pauses before stopping on the first application dependency. Startup address and
compiled root URL come from the engine-only pipe; stdout and stderr are always
logs. Go commits the exact transcript only after EOF and withholds bootstrap
stdin until then. Empty, partial, oversized, invalid UTF-8, unknown and trailing
records fail closed. Embedded artifact digests reject synchronized manifest and
archive replacement. Waiting user targets remain private until the engine
confirms that its blocking inspector state is installed and closes the pipe.
Main inspection uses the independently patched CLI; event workers are excluded.

Native create-before-debug-session behavior is recorded in
[corrected creation probes](../reports/inspector-create-corrected.json). Native
main inspection may stall on `Runtime.enable` when there are no incoming HTTP
requests: [idle diagnostics](../reports/inspector-native-expanded-diagnostic.json).
A probe with periodic health requests succeeds:
[main HTTP activity probe](../reports/inspector-native-main-wake.json).
The main session in `scripts/probe_inspector.py` explicitly includes that HTTP
activity. Passing it does not establish equivalent idle debugger scheduling.

Multi-client ownership changes during bootstrap, inspector timeout/resource
accounting, all CDP commands, pause/disconnect combinations and alternative
source graphs still need broader coverage. Inspector-specific real-engine race
tests additionally exercise shutdown while unattached or paused and HTTP
requests waiting for debugger startup. Historical engine-only prototype reports
remain separate from the current packaged runtime verification.
