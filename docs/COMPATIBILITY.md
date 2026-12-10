# Compatibility contract

Reference source: sibling `../edge-runtime`, `v1.76.2-1-gc662d97` (`c662d97`).
Reference executable: `supabase/edge-runtime:v1.76.2`, pinned by digest in Compose.
These are different revisions; the source-only toolchain changes are not runtime test evidence.

The requested goal is full native functional parity. Completion requires all
contracts below to have executable evidence. Passing a subset is not full parity.
The user explicitly confirmed on 2026-09-15 that confirmed native defects should
be fixed and documented as compatibility differences. Native reproductions and
Go regression checks are retained separately from equivalent-case pass counts.
Earlier progress-log entries describe the prior working assumption; this decision
supersedes that pending preference.

Implementation: Go HTTP server, worker pool, supervisor, control protocol and
operational tooling. JavaScript/TypeScript/WebAssembly execution uses independent
Deno/V8 processes. The Go service does not invoke Supabase's Rust edge-runtime.
This is not a pure-Go JavaScript VM and does not yet establish native isolate
security or resource-accounting equivalence.

Required contracts:

- CLI: start/bundle/unbundle, environment defaults, policies, TLS, inspector,
  graceful exit, request timeouts, module cache, static files, telemetry.
- Main/user/event runtimes and their distinct namespaces and privilege boundaries.
- Worker creation/reuse/forceCreate/cleanup, inline modules, entrypoints, ESZIP,
  import maps, deno.json/workspaces, npm/CommonJS/JSR/HTTP imports, decorators.
- HTTP: methods, body streaming/backpressure, multipart, binary, headers/cookies,
  redirect and null-body status behavior, aborts, idle/read/wait timeouts, TLS.
- WebSocket: main and user workers, binary frames, close codes, node:ws.
- Web and language APIs: Fetch, streams, crypto, WASM, URL, timers, encoding,
  node builtins, legacy Deno serveHttp and default-export fetch handlers.
- Lifecycle: load, beforeunload reasons, unload, drain, waitUntil,
  uncaught failures, automatic worker recovery and event-worker delivery.
- Isolation: explicit environment, permissions, virtual static/tmp/S3 filesystems,
  subprocess prohibition, cross-worker/control-plane access prevention.
- Limits: V8 heap+external memory, active JS CPU soft/hard budgets, wall clock,
  per-worker/per-request/oneshot scheduling and termination semantics.
- Native extensions: runtime/heap metrics, AI/ONNX and inference streaming,
  tracing, project attribution, shared outbound trace rate limits.

Test statuses and measured limitations are recorded in reports. Unsupported
options must fail explicitly rather than silently being treated as compatible.

Primary API references: local `types/global.d.ts`, `cli/src/flags.rs`,
`ext/runtime/js`, `ext/workers`, `ext/event_worker`, `ext/ai`, `crates/fs`,
`crates/base/tests/integration_tests.rs` and source fixtures.
Deno engine CLI: https://docs.deno.com/runtime/reference/cli/run/
Deno permission model: https://docs.deno.com/runtime/reference/permissions/

## Verified implementation snapshot

The Docker suite covers HTTP, worker, module, extension and filesystem cases;
[functional.json](../reports/functional.json) records the exact latest pass count. A separate suite
covers main/event startup, Boot/Shutdown event delivery, HTTP+TLS, and both
producer/consumer directions for ESZIP, including the compiler fixture.
Real-Deno Go tests run with `-race`, including concurrent preparation and compiled-template coalescing,
engine/control authentication, original URL preservation, strict environment
visibility, cleanup/recovery, aborted boots, Node HTTP, streaming and idle-body
timeouts. ESZIP tests use a native-produced fixture, corruption, every truncated
prefix, and path traversal/collision rejection.

Implemented mechanisms, with limits:

| Contract | Implementation and current evidence |
| --- | --- |
| JS/TS, WASM, Web APIs | Deno/V8 2.1.4; deterministic WebCrypto/WASM tests |
| HTTP ingress | Go HTTP/TLS with HTTP/1.1 and explicit HTTP/2 prior knowledge; native no-ALPN and TLS function-URL behavior, keepalive extension and socket drain. Methods, binary, multipart, cookies, null responses and redirect-body behavior are covered. Slow request headers/body, main/user response-idle timing, streamed backpressure, parallel HTTP/2 reuse and WebSocket idle/long cases have Docker evidence. The extended probe also covers negotiated WebSocket subprotocol visibility, close code 1008, binary echo/client cancellation, large HTTP/2 flow, HTTP/2 cancellation followed by health, and a slowloris header; exhaustive frame/extension/flow-control combinations remain open. See [networking](NETWORKING.md) and [request timeouts](REQUEST_TIMEOUTS.md). |
| Streaming | Request/response transfer with backpressure; internal HTTP/1 full duplex, upload-completion ordering, timed chunks and idle-body cancellation |
| WebSocket | Main/user bridging; actual text and binary frame round trips |
| Modules | User graphs captured with independent Deno standalone compilation; declared JSON/TS/HTTP modules are immutable, graph-external file/HTTP/blob imports fail, data URLs and inline `data:` import maps work; `deno.json`, pinned npm/CommonJS and JSR cases. `noNpm` package discovery and `allowRemoteModules` have a focused Docker matrix; see [module controls](MODULE_CONTROLS.md). CommonJS entrypoints use Deno graph detection plus the exact pinned patched CLI; non-root workers receive private readable engine copies so CommonJS bootstrap remains isolated. User inspection on this CLI fallback completes the same v5 Unix-socket attestation and stdin gate as standalone graphs. Package-boundary CommonJS `index.js` inspection is a strict native/Go parity case. With Inspector enabled, pinned native v1.76.2 rejects a package whose user-worker `main` is `.cjs` with `unsupported media type Cjs`; Go fixes that defect, and the Inspector gate records the exact native 500 and structured BootFailure beside a successful Go CDP session and response. Package `main` resolution, workspace links, local npm `require()`, Node builtins, and ESM-child errors have Docker cases. An ESM `createRequire` regression test keeps ordinary TypeScript ESM graphs out of the fallback path. |
| Compiled templates | Bounded reuse for eligible local graphs with default permissions; content/config invalidation, concurrent-build coalescing, independent process/env/tmp, and eviction-safe executable leases have real-engine race tests. Remote/npm/configured/ESZIP graphs remain uncached. |
| Serving styles | `Deno.serve`, legacy `Deno.listen` + `serveHttp`, node:http, default-export fetch |
| Worker lifecycle | Reuse, force-create, cleanup, main/event/user processes, failure recovery, native promise-hook `waitUntil`. Argument identity, no thenable/species observation, rejection and retention have 26/26 focused Docker cases; native retention defects are separate differences. Pinned native v1.76.2 documents a CPU-limit teardown race between a structured `500 WorkerRequestCancelled` and an empty `503` served by `base/server`; lifecycle evidence records which native branch won, while Go must always return the structured 500. See [background tasks](WAIT_UNTIL.md). |
| Worker pools and cleanup | Per-service permits, forced overflow, round-robin reuse, per-request reservations, oneshot capacity one, CPU/quota defaults. Cleanup waits for ACKs instead of idle age, preserves waitUntil, and fences reuse while a zero-deadline query is pending. Go replaces the worker before an immediate post-cleanup create. The production release gate additionally requires all sixteen forced warmup workers to be synchronously retired before each generation becomes ready, binds a zero user-worker (UID 65532) process/cgroup sample, and rejects any worker reappearance before cutover. Pinned native v1.76.2 can return `count=0` before its queued retirement raises the retired flag, briefly exposing the old identity; the oracle accepts only an exact early-termination marker within three seconds followed by proven replacement, and records that branch as a compatibility difference. A bounded, expiring ID tombstone preserves `WorkerAlreadyRetired` when an idle-cleanup process exits before the raced fetch arrives; unknown, hard-stopped, and exited soft-limit or wall-clock early-drop IDs remain `InvalidWorkerResponse`, as in native; a request admitted before any non-hard exit stays retryable. A soft-limit or wall-clock retirement that lands inside the create→fetch handoff (the Go host crosses a control RPC where native is in-process) keeps the idle worker alive for at most 100 ms after the newest create, so that fetch gets the retryable `WorkerAlreadyRetired` instead of a destroyed worker; a fetch issued later (the cpu-zero probe waits 250 ms) still sees `InvalidWorkerResponse`. Dedicated Docker probes record these contracts. Native's partial-release HashSet scheduling timeout remains a recorded difference. |
| Worker option boundary | Known fields, boxed strings, true-only booleans, env tuples, exact u64 conversion and large deadlines have 56 equivalent focused Docker observations. Native max-u64 CPU overflow is a separate defect; nested structured options remain incomplete. See [WorkerOptions](WORKER_OPTIONS.md). |
| Environment | Explicit values; native set unsupported/delete no-op behavior; engine env permission enforcement |
| Limits | Instrumented Deno/V8 publishes active-isolate CPU and heap/external allocation statistics; Go owns module boot, CPU/wall retirement and hard termination. ArrayBuffer budgets and near-heap callbacks run inside V8. Three-policy and per-entry timer observations are recorded, with native interruption/zero-soft defects separate. Stock-engine fallback remains process based. See [resources](RESOURCES.md). |
| Host memory pressure | Visible cgroup v1/v2 working set, excluding inactive file cache. Go/glibc allocator pages are released above 70% before idle retirement; calls are serialized and throttled for one second except above 90%. The old image reproduced a 1 GiB container OOM. Two early-policy stress runs and one optimized-policy 30-sample run completed; the optimized candidate also passed 101 core cases. Active/reserved/host-I/O/waitUntil work is protected. This remains different from native isolate accounting; see [host memory evidence](HOST_MEMORY.md). |
| ESZIP | v2.0-2.3 framing, three checksum modes, native rkyv entrypoint metadata; independent Deno compile-only output, decorator metadata, configured JSX and source maps. Managed npm snapshots retain Deno peer-context IDs while materializing native base-version and copy-indexed VFS layouts; the four-way single-context probe is in [npm-peer-context.json](../reports/npm-peer-context.json), and the two-copy colliding-context probe is in [npm-peer-collision.json](../reports/npm-peer-collision.json). Public unbundle/stdout has separate raw-file/static/BYONM and legacy-output checks; complete legacy VFS migration remains open. See [BYONM](BYONM.md). See [CLI extraction](UNBUNDLE.md). |
| Observability | Runtime/heap counts, Boot/Log/Shutdown events, structured process logs, and Go-owned OTLP application traces/metrics/logs with independent Deno API/context. Native engine-internal spans and complete exporter equivalence remain open; see [telemetry evidence and limits](TELEMETRY.md). |
| Runtime facade | Native version/OS identity, no Worker/shared memory, user process mocks, init-only sync file APIs, beforeunload reason, concurrent request trace context |
| Runtime initialization | A private one-shot Deno/V8 boundary wraps the user graph. The release contract requires 28 paired observations for static dependencies, top-level await, microtasks, static I/O, WebCrypto digest fulfillment/rejection/brand/unhandled-rejection/request-time behavior, data URLs, network and timers. It also requires 128 strict Go WebCrypto trials with exact unique nonces and module-instance UUIDs in sixteen fresh eight-request containers, with zero post-await `asset` reads and global-label cleanup proof; stock engines are rejected. The pinned native image may retain init-only access when a WebCrypto promise settles before module evaluation returns. Go deliberately fixes that defect by closing a monotonic JS latch before the promise returned to user code settles. Startup verifies and wraps the exact twelve-method surface; the oracle covers every method's descriptor/name/length and invalid-receiver brand rejection, plus the listed `digest` paths. The wrapper returns a new promise, so immediate-rejection versus `queueMicrotask` ordering differs from native, and even an unawaited initialization-time WebCrypto settlement closes the latch before later top-level work. `Function.prototype.toString()` exposes the proxy/native-code form instead of Deno's implementation-source string. These fail-closed differences are explicit contract rows. See [initialization evidence](RUNTIME_INITIALIZATION.md). |
| Static/tmp files | Go static snapshots with glob patterns; Deno static-only reads, virtual temporary paths, write/file-handle/stream/copy quotas, recursive-copy accounting, failure/deletion recovery and custom tmp directory cleanup. Confirmed native stream/copy defects are fixed and recorded separately; see [temporary quota corrections](TMP_QUOTA.md). |
| S3 files | Independent Go AWS SDK; Deno/Node paths and handles, init-time sync API, markers/directories, copy/stat/remove, streams, multipart writes, background close, retry cancellation, transient body failure with one native-shaped ranged resume, 50 MiB retention and 120-iteration stream close/reuse soak; host fault tests cover provider HEAD/DeleteObjects/PutObject errors and flush ordering, with a separate local MinIO comparison suite. The optional [real AWS matrix](S3_AWS_MATRIX.md) has a fail-closed credential, temporary-bucket, transport-fault and cleanup contract; a blocked or local-only result is not AWS evidence. AWS provider and exact diagnostic-message parity remain open until that matrix passes in the target account/region. |
| Node FS | Engine polyfills share the Deno VFS across named/default/CommonJS APIs; descriptor writes, numeric opens, Node streams, cp and lutimes have targeted adaptations and Docker cases |
| Permission facade | Cached granted query/request/revoke statuses; actual engine restrictions remain enforced. Outbound network all/host/blocked/deny-all cases are compared in Docker. Go permits only the runtime-configured public HTTP/TLS loopback ports for native-style internal requests; other loopback targets are rejected across fetch, Deno connect, static and dynamically imported Node net/HTTP(S)/TLS/HTTP2, and WebSocket, with the private control bridge kept outside the user facade. Linux `loopback-policy=required` additionally applies an owner-based IPv4/IPv6 OUTPUT firewall to UID 65532, including IPv4-mapped IPv6 destinations, with a fresh connection to a root-owned second listener blocked in Docker; `reports/loopback-policy-docker.json` records the rule and identity evidence. See [module controls](MODULE_CONTROLS.md). |
| Native extensions | Microsoft ONNX Runtime 1.20.1 C API, numeric/string inputs and dynamic outputs; gte-small WordPiece embeddings; checksummed disk cache, native model IDs and worker-owned session cleanup; external Ollama/OpenAI-compatible JSON/streams; shared fetch trace budgets and project User-Agent |

## Remaining work required by the full-parity goal

This list is part of the requested scope, not an exclusion from it.

The flag-by-flag [CLI audit](CLI_COMPATIBILITY.md) distinguishes implemented
behavior, explicit rejection, syntax differences and unimplemented options.

1. **Complete isolation and filesystem semantics.** Native Deno internal-namespace absence and global namespace descriptors now have targeted corrections and role-specific probes; see [namespaces](NAMESPACES.md). Native provides virtual
   code/static/tmp/S3 filesystems. Deno static snapshots, temporary paths and
   direct-write/file-handle quotas are implemented. Node named/default/CommonJS routing, native synchronous blocklists and selected
   descriptor/stream/copy cases now have evidence. Exhaustive npm ESM builtin
   resolution, direct-op Node APIs, exhaustive S3 error/retry/shutdown behavior,
   symlinks, archive VFS, permission
   combinations and adversarial module access still require work. The public-port loopback allowlist plus Linux owner firewall are bounded evidence, not proof of every network-namespace, DNS-rebinding or non-Linux firewall combination.
   Underlying Deno module URLs and nested filesystem error messages differ from
   native virtual URLs; the suite retains raw responses and compares these cases
   by independently asserted behavior and error class. External-network
   deny-all is implemented, but custom permissions retain loopback access for
   the private authenticated worker transport. `allow_all` expands the Deno
   net/read/write/import/sys categories while env remains scoped to `envVars`
   and run/FFI remain denied; virtual host paths are still blocked. Native and
   Go agree on these capability classes in the bounded probe, although
   backend-specific permission diagnostic text differs. Other permission
   combinations need exhaustive coverage.
   Package asset reads/stat/listing and read-only handles now cover managed
   package directories with canonical-path checks against escaping symlinks.
   User file:// fetch uses the virtual filesystem, including static snapshots,
   temporary files and S3; source files are rejected. Response URL/type/clone,
   immutable headers, abort and empty BYOB reads are tested. Its response adapter
   deliberately depends on the pinned Deno 2.1.4 own-symbol representation and
   rejects an incompatible representation at initialization.
   Native package FsFile reads ignore the offset and never reach EOF; consuming
   its unbounded stream exhausted two 1 GiB native test containers. Go keeps
   ordinary seek/EOF behavior. This is an explicit behavior difference, not a
   compatibility pass. A separate bounded diagnostic also records the different
   error class for a top-level bare createRequire of npm package.json. See
   `reports/known-differences.json`; these probes are not an exhaustive gap list.
2. **Complete resource/lifecycle equivalence.** The instrumented engine meters
   active Deno/V8 polls plus the calling worker's completed ONNX CPU scopes.
   GTE includes tokenization, inference and pooling; downloads/model setup are
   excluded. Worker boot, allocator limits and three CPU timer paths now have
   paired Docker evidence. Exception CPU, full mem-check capture fields and pre-listener cleanup now
   have paired evidence. Exact per-policy CPU rounding, full long-error text
   and source locations, warning/interrupt ordering, exhaustive GC/allocator
   behavior and inspector interactions remain open. The required patched engine
   removes the former process-sampling and timer-boundary fallback. See
   [resources](RESOURCES.md) and [runtime initialization](RUNTIME_INITIALIZATION.md).
3. **Complete ESZIP and module contract.** Managed explicit-npm snapshots and
   package-file VFS are implemented, including transitive dependencies, multiple
   versions and verified copy-indexed peer-context layouts. A two-context
   collision fixture now passes native/Go producer and source-absent consumer
   checks; broader peer-resolution layouts, remaining BYONM resolver/configuration edges, complete npmrc precedence and credential-source combinations, complete workspace and
   VFS metadata, static-asset special paths/glob/override cases, source-map edge cases,
   full compiler/workspace options, all native CLI flags and
   unbundle malformed-input and legacy migration edge cases remain incomplete. The Go bundler explicitly rejects
   module graph entries it cannot package.
   Basic static-resource metadata and opaque payloads are now implemented with
   separate asset extraction. Eight network-none/source-absent Docker checks
   cover native/Go producers and consumers, including combined npm/static
   archives, specifically inside user workers. Original source files can be
   absent and remain inaccessible through the static read facade.
4. **Native extensions.** Typed ONNX sessions and gte-small now execute through
   the independent Microsoft CPU library. Main-worker session cleanup, worker
   ownership, persistent cache/checksum layout and native URL/content session IDs
   have executable coverage. Complete URL canonicalization, tensor/output/GPU/error
   behavior remain incomplete. ONNX thread CPU is now attributed to the calling
   worker's budget; comprehensive timing and cancellation equivalence still need
   evidence. The current implementation caps model and individual output tensor
   buffers at 256 MiB; this is an additional limit, not evidence of native parity.
   Complete project attribution across networking APIs, OpenTelemetry and some
   diagnostics remain. External inference and shared fetch trace limits have
   passing Docker comparisons. Configured S3 has its own passing local suite;
   Application telemetry now has a Go-owned exporter and an independent Deno
   API/context facade. Full engine-internal tracing, exporter options, metrics
   edge cases and networking instrumentation remain in scope; see
   [telemetry evidence and limits](TELEMETRY.md).
5. **HTTP and operations coverage.** The 20-case HTTP/2/TLS/backpressure/
   WebSocket probe, the 12-case extended HTTP/2/WebSocket/slowloris probe, and
   44-case request-timeout matrix now cover the requested bounded combinations.
   Exhaustive frame/extension/flow-control cases, signal-driven shutdown
   ordering, main crashes and longer-duration resource tests still need
   execution. The public `Deno.watchFs`/`Deno.FsWatcher` names now match the
   native runtime's absence; the targeted Node watcher path remains separate.

The Docker suite uses deterministic independent fixtures, not the entire Rust
integration suite. Remote npm/JSR tests need registry connectivity. No production
or cloud deployment, tenant data modification, or performance/SLO guarantee is
part of the evidence recorded so far.

## Observed native quota boundary

A newer bounded diagnostic corrects an earlier inference: native
`FsFile.writable` does enforce the underlying byte quota, but its overflowing
`writer.write()` resolves while `writer.closed` rejects. The former Go stream
actually wrote over quota. Three repeats per image establish the distinct
behaviors in [temporary quota corrections](TMP_QUOTA.md). Historical reports
that called this a native disk-quota bypass are superseded by that observation.

Native `copyFile` and `cp` check cached quota without adding copied bytes. Go now
charges file and recursive copies, serializes concurrent reservations, releases
failed reservations and rejects stream overflow. Its core, quota and package/race
evidence is recorded separately from equivalent-case counts. Complete filesystem
isolation and overlapping removal/in-flight accounting remain unfinished.

An exploratory direct request-body echo (`new Response(req.body)`) returned only
its first upload chunk in the pinned native runtime, while Go returned both
chunks. That failed native-oracle probe is retained in
`functional-native-direct-stream-probe.json`; it is not counted as a passing
comparison. The positive streaming-upload case explicitly consumes the upload
before responding. Exact direct-body resource ownership remains part of the
unresolved streaming compatibility contract.

## S3 evidence and limits

The S3 suite uses pinned local MinIO with dedicated Go/native buckets. The
current Docker gate passed 17/17 contracts, including initialization-time
synchronous reads/writes, directory markers/listing/removal, copy with encoded
keys, handle state, unsupported operations, Deno/Node streams, Node numeric
descriptors and FileHandle, and validated 6 MiB/50 MiB multipart data
(`reports/s3-boundaries-functional.json`). The post-gate probes passed 4/4
configured-retry cases (`reports/s3-retry-post-s3.json`), 2/2 50 MiB retention
cases from the canonical gate, and 60 stream close/reuse iterations per runtime
with no uncaught logs (`reports/s3-longrun-post-s3.json`). These
are pinned local-MinIO results, not AWS-provider or complete permission/retry
equivalence evidence. The transient-body ranged-resume path is covered by the
race-safe `internal/s3fs/TestReadResumesTransientBodyFailure` unit test; it is
not a claim of AWS fault-injection coverage.

The native object is finalized on handle drop. `sync()` only waits for existing
multipart tasks; it does not finalize the object. In the first probe, immediate
close/read sometimes observed NotFound before the native background task was
registered. Raw results remain in `reports/s3-first-probe.json`; the positive
suite yields before checking the final object. Go registers its close barrier
before returning. Exact registration timing therefore remains a known difference.

Go now stages full parts in temporary-file-backed background tasks and joins
them at `sync()`/close, matching native's temporary mappings without retaining
every queued part in the Go heap. The Go reader keeps the provider body tied to the filesystem lifetime across
private control RPCs, preserves bytes returned with EOF, and performs one ranged
resume for retryable body failures. Exact queue depth and temporary-storage
accounting, throughput/backpressure, network-partition recovery, retry
connection behavior and shutdown/drain still need further alignment. Node
invalid-argument/positional I/O and additional FileHandle methods also require a
broader oracle suite. The private synchronous helper has a 120-second transport
timeout, an additional boundary to evaluate.

A dedicated Docker probe creates 1001 objects and recursively removes the
prefix. The pinned native image sends one `DeleteObjects` request, returns an
error and leaves all 1001 objects; Go splits the operation into 1000+1
requests and leaves zero objects. This is a confirmed native provider-limit
defect fixed in Go, recorded separately from parity counts in
[`s3-large-delete.json`](../reports/s3-large-delete.json). The probe cleans
both buckets after each run.

The cross-runtime provider-fault fixture in
`reports/s3-provider-faults.json` adds six Docker cases. Native and Go both
surface an initial `GetObject` failure from whole-file `readFile`/`readTextFile`,
both surface a truncated whole-file body as an error without issuing a ranged
retry, and both return from `close()` while the background `PutObject` failure
is recorded. Go still performs the native-shaped one-range resume for an
already-open streaming handle; that path is covered by the race-safe unit
test. These are deterministic local HTTP faults, not AWS partition or
multi-hour provider evidence.

## Compiler and private bridge boundaries

The Go ESZIP bundler now calls the independent Deno resolver and compile-only
cache, using the entrypoint directory for config discovery. It does not execute
function modules. Emitted decorator design metadata and configured JSX are
packaged as JavaScript; cache trailers are removed and separate source maps are
restored as inline maps on Go extraction. A real-engine regression deletes the
original TSX source before offline execution. Each bundle uses a fresh private
DENO_DIR; Deno 2.1 managed npm package files are therefore collected from the
workspace `.deno` materialization when the resolver creates it. Explicit npm
   roots, transitive dependencies, multiple versions and copy-indexed
   peer-context layouts have native/Go Docker evidence. A scoped private
   registry fixture also verifies bearer authentication, archive token hygiene,
   and all four native/Go offline consumers. Broader peer-resolution, npmrc
   precedence and credential sources, BYONM, workspace and package-asset edge
   cases remain unfinished.

A controlled builtin-override probe found that the earlier Go bridge exposed its
private worker token through JSON/TextEncoder and raw Request/Headers hooks.
`reports/bridge-isolation-before.json` records only booleans, never credentials.
The bridge captures required builtin methods before user import and uses null
prototypes for credential-bearing private records. The regression also covers
WeakMap and array iterator hooks. These checks do not establish complete sandbox
equivalence. Legacy connection and private Fetch hook exposures have subsequent
corrections; see [legacy HTTP](LEGACY_NETWORK.md) and
[private transport](PRIVATE_TRANSPORT.md). Node HTTP/raw sockets and other engine
boundaries still require adversarial work.

S3 `using`/explicit disposal dispatches through the virtual resource adapter,
including idempotent repeated disposal. Node FileHandle preserves the engine's
method surface and supports stat/BigIntStats/readFile/writeFile. A reused native
worker stalled in an expanded probe mixing asynchronous S3 I/O and synchronous
fstat; raw timeout evidence is retained in `s3-bridge-dispose-probe.json` and
`s3-native-sequence-debug.log`. A fresh worker completed that original probe.
The regular positive suite checks synchronous fstat during initialization and
keeps reused-handle async checks separate. The original mixed call remains
reproducible with `case=node-handle-extra&sync=1&debug=1`; exact cause and timing
are still under investigation and this difference is not counted as parity.
