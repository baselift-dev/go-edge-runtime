# Go Edge Runtime

[简体中文](README.zh-CN.md)

A Go implementation of Supabase Edge Runtime's server and worker management,
using independent **Deno 2.1.4 / V8 processes** to execute existing JavaScript,
TypeScript and WebAssembly functions. It does **not** run Supabase's Rust
`edge-runtime` as its backend.

**Status: active rewrite. Full native parity is not yet achieved.** The exact
contract and remaining gaps are in [COMPATIBILITY.md](docs/COMPATIBILITY.md).
Passing the included cases establishes those cases only.

## Run the Docker comparison

```bash
RUN_BENCHMARK=1 scripts/verify.sh
```

The script first builds the independent Deno engine from pinned upstream source
with the [inspector, resource and initialization extensions](engine/README.md). This initial source build
can take tens of minutes and needs several GiB of free disk. For a direct image
build, run `bash scripts/build_engine.sh` before `docker build -t go-edge-runtime:local .`.

- Go: `http://127.0.0.1:19080/hello`
- Native: `http://127.0.0.1:19081/hello`
- Disposable S3 test endpoint: `http://127.0.0.1:19082`
- Health: `/_internal/health` (implemented by the shared main function)
- Metrics: `/_internal/metric` (implemented by the shared main function)

Both services execute the same files under `integration/functions`. Each gets
2 CPU, 1 GiB memory and 256 PIDs. Docker image digests are pinned in
[compose.yaml](compose.yaml). The checked-out native source is
`v1.76.2-1-gc662d97`; the tested native executable is the `v1.76.2` image.

Only the task's `go-edge-parity` containers are managed by Compose. Stop them
with `docker compose down`.
The verification script also starts the pinned MinIO `s3` profile, creates two
dedicated test buckets, and executes the same filesystem fixtures against both
runtimes. It does not connect to AWS.

## Build and run locally

Requires Go 1.24+, a C compiler, and Deno **2.1.4** on Linux.
Local inference additionally needs Microsoft ONNX Runtime **1.20.1**. Docker
includes that CPU library and the system CA bundle.

User workers need the matching patched standalone runtime. Docker includes the
SHA-256-verified custom archive and CLI. For a local setup, run
`bash scripts/build_engine.sh` and set
`DENO_COMPILE_CACHE="$PWD/.cache/denort-resources-v5-runtime"`. Startup rejects
stock or older archives because they lack the exact module-initialization
boundary.

`scripts/install_denort.sh` is a fail-closed diagnostic helper, not an engine
installer. Ordinary invocation is rejected. Its explicit `--diagnostic-stock`
mode downloads an unmodified upstream archive under an incompatible filename,
writes an `UNSUPPORTED.txt` marker, never creates a capability manifest, and
refuses production cache paths. It is useful only as a negative comparison.

`engine/package.py check` binds a cached archive and CLI to the hashes declared
by the local build manifest and to the exact current engine inputs. The manifest
is local and unsigned, so the check is not proof against an actor that can
rewrite both the artifact and its manifest. Production packages therefore keep
the cache inside the immutable image. The production Go binary embeds the exact
archive and CLI hashes, and the host also requires the v5 Unix-socket transcript
plus EOF before it publishes an inspector target.

```bash
docker build -t go-edge-runtime:local .
docker run --rm -p 9000:9000 -v "$PWD/integration/functions:/app/functions:ro" \
  go-edge-runtime:local start --main-service /app/functions/hello --port 9000
```

Use `start --help` for the currently implemented flags. Custom main functions
use the native `EdgeRuntime.userWorkers.create(options)` and `worker.fetch(req)`
API. A minimal router is included in `integration/functions/main/index.ts`.
The `/app/functions` paths in that router target the Docker layout; the `hello`
service above runs directly without it.

Global `--verbose`/`-v`, `--quiet`/`-q` and `--log-source` may appear before or
after the subcommand. Quiet filters host logs; main/event console output remains
visible. User console messages go to the event worker when configured. See the
[CLI compatibility audit](docs/CLI_COMPATIBILITY.md) for remaining differences.

The [options v2 snapshot](reports/COMPARISON-options-v2.md) records the latest
complete functional gate and three-round Docker performance comparison, including
nested options, namespace isolation, S3 retry and long rate-window corrections. The [BYONM snapshot](reports/COMPARISON-byonm.md) records the completed packaging/runtime gate, including the CLI extraction/stdout checks.

`bundle --output -` writes an ESZIP to stdout. `unbundle --eszip archive.eszip`
defaults to the current directory, preserves unrelated files and overwrites matching
files. Use `--output` to select another directory. Source/static/BYONM export and
legacy archive checks are described in [the CLI extraction contract](docs/UNBUNDLE.md).
The legacy tests use the supplied native sibling checkout (`--legacy-root` can
point the unbundle probe at another copy of those fixtures).

BYONM archives support local packages, scoped import maps, workspace exports and
package-resource reads. The Go packager converts independent Deno compiler VFS
and resolver data into ESZIP. The [BYONM contract](docs/BYONM.md) records offline
producer/consumer checks and remaining limits. The complete verification command
also generates and tests a remote-module archive after its download server closes.

The Docker engine now publishes isolate CPU and V8 allocation usage through a
private shared mapping. Go supervises module boot and runtime budgets;
[resource contracts](docs/RESOURCES.md) record tested policy behavior, complete
mem-check capture fields, measured exception CPU and cleanup before HTTP listener
startup, plus remaining timing/error-text boundaries.

The same engine exposes a private one-shot boundary around initial user-module
evaluation. Static dependencies, top-level await, WebCrypto, data URLs, network
and timers have a paired native/Go Docker probe; the callbacks are deleted before
user code. See the [runtime initialization contract](docs/RUNTIME_INITIALIZATION.md).

Worker module controls now preserve native `noNpm` semantics: the option disables
`package.json` discovery while explicit `npm:` imports remain available.
`allowRemoteModules` and outbound `allow_net` all/host/deny cases have a paired
Docker matrix. Deny-all retains the authenticated loopback engine bridge, an
architectural difference described in [module and network controls](docs/MODULE_CONTROLS.md).

The Go process owns the public HTTP/TLS listeners, an authenticated loopback
control API, worker reuse, streaming reverse proxies, process supervision and
shutdown. Each main, event or user worker has a distinct engine process. An
embedded bootstrap adapts Deno's server APIs and Supabase namespaces.

Public TCP and TLS listeners support HTTP/1.1 and explicit HTTP/2 prior knowledge.
TLS ALPN, function URLs and keepalive shutdown follow the pinned native behavior;
slow uploads and main/user response-idle boundaries have a paired HTTP/TLS matrix;
see [networking contracts](docs/NETWORKING.md) and [request timeouts](docs/REQUEST_TIMEOUTS.md). The experimental
keepalive deadline ratio accepts 0..95 and shares the total graceful-exit deadline.

Before starting a user worker, Go asks the independent Deno compiler to capture
its declared module graph without executing application code. The worker runs
that standalone image; a generated import map blocks fallback to original host
files. Declared local/remote modules are snapshots, unlisted file/HTTP/blob
imports fail, and dynamic data URLs remain supported. This preparation adds
cold-start time and disk use. Main/event workers still use the Deno CLI loader;
broader Node loader isolation remains unfinished.

Docker supports `--inspect[=IP:PORT]`, `--inspect-wait[=IP:PORT]`, and
`--inspect-brk[=IP:PORT]`; `--inspect-main` adds ordinary main-worker inspection.
Go serves `/json/list`, `/json/version` and CDP WebSockets. Break-on-start stops
at the first application dependency after bootstrap initialization. A waiting
worker can be created before a debugger attaches; its HTTP requests wait for the
handler to start. Every supported user mode must complete the engine's private
v5 Unix-socket transcript and close its endpoint before Go releases bootstrap
stdin or publishes its target. The binary embeds exact engine hashes, so an old
binary and self-authored manifest cannot satisfy that runtime check. The host publishes waiting targets
only after the engine has entered its blocking inspector state, and the engine
polls each new handshake before parking so the first CDP command cannot lose its
wake. CommonJS graphs use the exact pinned patched CLI and complete the same
socket, EOF and stdin-gate protocol. The Docker gate uses package-boundary
CommonJS `index.js` as a strict native/Go comparison. With Inspector enabled,
pinned native v1.76.2 rejects a package whose user-worker `main` is `.cjs`; Go
fixes that defect, and the gate separately requires the exact native 500,
structured BootFailure evidence and a successful Go CDP session and response.
On Linux the socket cannot be recreated
through `/proc/<pid>/fd`; required owner-policy workers start as root only long
enough for the pinned engine to disable dumpability, clear groups, drop every
UID/GID to 65532, disable dumpability again and verify that no capabilities
remain before attestation. It enables and verifies `no_new_privs` before the
drop so later exec cannot regain privilege through setuid bits or file
capabilities. Event workers are excluded. Full inspector
resource/lifecycle equivalence is still under validation; see
[CLI compatibility](docs/CLI_COMPATIBILITY.md).

For default-permission local graphs without npm, remote imports or custom config,
Go reuses immutable compiled templates in a bounded in-memory index. Every reuse
checks source contents and configuration presence; each worker starts a fresh
process in its own temporary directory. `noModuleCache` and
`--disable-module-cache` bypass the template cache. Other graphs are compiled
separately. S3 endpoints and credentials remain in a manager-owned host object;
the child graph receives only an S3 capability bit, so S3-configured workers can
reuse the same immutable template while keeping their host state isolated.
Eviction removes the cache's link without invalidating live workers.

Worker requests retain their original URL and application headers. Internal
routing credentials are removed before Deno handlers receive the request.
User workers receive only explicit environment variables. Subprocess and FFI
permissions are denied by the engine. This process/permission model has **not**
been established as equivalent to native V8 isolation; see the contract gaps.

The working tree also contains [namespace corrections](docs/NAMESPACES.md) and
[nested WorkerOptions conversion](docs/WORKER_OPTIONS.md). Their staged checks
passed. The first complete worker-api gate stopped on a recorded native
cancellation-response race. S3/context conversion and large rate-window fixes
are included in the passing options v2 complete gate. Its 60 performance samples
had zero response errors; Go throughput was 0.33–0.95 times native in these workloads.
The current verified image includes [legacy connection isolation](docs/LEGACY_NETWORK.md),
a [private host transport](docs/PRIVATE_TRANSPORT.md), corrected
[temporary quota accounting](docs/TMP_QUOTA.md),
[host allocator pressure relief](docs/HOST_MEMORY.md), and the
[exact initialization boundary](docs/RUNTIME_INITIALIZATION.md), plus the
[request timeout boundary](docs/REQUEST_TIMEOUTS.md). The second complete-gate
attempt passed 37 functional stages and startup before the old Go image was
OOM-killed during performance sampling; its 56/60 partial samples are invalid.
The historical bounded candidate
`sha256:c14040035ae6f04b6260ef2953517f7a3eaef87ad24746fa9f7fdd8f75b21335`
passed all 42 stages, 101/101 paired core cases, 18/18 initialization cases,
22/22 module-control observations (including `allow_all`), 40/40 equivalent
request-timeout observations and four recorded defect/fix observations,
all-package race tests and the complete 60-sample alternating comparison with
zero response errors or OOM. Its Go/native median RPS ratios range from 0.37 to
0.96 in these workloads; see the [frozen historical report](reports/COMPARISON-allow-all.md).
Those results predate the current 52-stage, 89-artifact production contract.
Production admission now requires a fresh immutable-image gate, real AWS fault
matrix, isolation matrix and 24-hour mixed-load soak; prior reports are not
substitutes for that release evidence.

## ESZIP

```bash
bin/edge-runtime bundle --entrypoint ./integration/functions/hello/index.ts \
  --output hello.eszip --checksum sha256
bin/edge-runtime start --main-service ./hello.eszip
bin/edge-runtime unbundle --eszip ./hello.eszip --output ./unbundled
```

Go implements ESZIP v2 framing and no-checksum/SHA-256/XXH3 integrity, safe
extraction, and native v2 entrypoint metadata. Deno resolves source dependencies;
the independent Deno compiler emits JavaScript without executing the modules. Native-to-Go and Go-to-native execution are tested
for basic modules and configured decorators/JSX. Managed npm snapshots and
package files can be packaged and extracted for offline loading, including
transitive dependencies and multiple root versions. User workers support package
asset reads, path metadata, read-only handles and virtual file:// fetch. Native
package-handle offset/EOF bugs and bare require error-class differences are
recorded separately in [known differences](reports/known-differences.json).
Peer contexts, complete BYONM/workspace metadata, exhaustive package APIs and
several bundle options remain incomplete. Public `unbundle` exports source and
static files into the selected directory without generating a runtime import map.

`bundle --static 'path/**/*.txt'` includes opaque resources without replacing
compiled code. Static text/binary resources, relative and file-URL reads, and
combined npm/static archives are tested in source-absent user workers in both
producer/consumer directions. Special filenames, all glob variants and complete
native metadata coverage still need broader validation.

## OpenTelemetry

Go exports application traces, metrics and logs over OTLP HTTP JSON or Protobuf.
Enable main/event tracing with `--enable-otel`; user workers use `otelConfig`
with snake_case fields. Existing functions access the OpenTelemetry API through
the independent Deno provider. Native engine-internal spans, complete exporter
behavior and some instrumentation remain unfinished. Native Capture crashes;
Go fixes it and records the difference. See [configuration and executed evidence](docs/TELEMETRY.md).

User `EdgeRuntime.waitUntil` preserves argument identity without invoking thenable
or Promise species hooks. Unhandled rejection remains fatal; graceful exit waits
for pending tasks. Native settled/duplicate/proxy retention defects are fixed and
recorded separately in [background task compatibility](docs/WAIT_UNTIL.md).

Worker creation converts native scalar options, environment tuples and u64
budgets before the Go control request. Large valid wall budgets remain live;
the native maximum-u64 CPU overflow defect is recorded separately. Temporary,
permission, telemetry and trace-rule options have additional structured conversion;
S3 and context have additional executed conversion checks. Remaining nested
cases and full serde_v8 equivalence are unfinished. See [option contracts and evidence](docs/WORKER_OPTIONS.md).

## Local AI and ONNX

The Go host calls the independent Microsoft ONNX Runtime C API. Functions use
`globalThis[Symbol.for("onnxruntime")]` for typed tensors and model sessions, or
`new Supabase.ai.Session("gte-small")` for embeddings. The built-in model uses
WordPiece/Bert tokenization, 512-token truncation, 128-token minimum padding,
attention-mask mean pooling and optional L2 normalization. Model downloads require
network access. The external Ollama/OpenAI-compatible inference APIs remain available.

Models and tokenizers use a checksummed disk cache (`EXT_AI_CACHE_DIR`, or the OS
user cache directory). Corrupt entries are downloaded again. Sessions remain
owned by the workers that loaded them; main workers can release unowned sessions
with `await EdgeRuntime.ai.tryCleanupUnusedSession()`, which returns a bigint.

For a local build, install the pinned upstream CPU library and set its path:

```bash
scripts/install_onnx.sh "$(uname -m)" "$PWD/.cache/onnx"
export ONNXRUNTIME_LIB="$PWD/.cache/onnx/lib/libonnxruntime.so.1.20.1"
CGO_ENABLED=1 go build -o bin/edge-runtime ./cmd/edge-runtime
```

`CGO_ENABLED=0` builds support function hosting but explicitly reject local ONNX
inference. Set `TEST_ONNX_LIB` to run real ONNX unit tests. Docker runs those tests
and compares the function APIs against native. Completed inference thread CPU is
charged to the calling worker's CPU limits, including GTE tokenization and pooling.
Complete URL canonicalization, large-model/GPU support and resource/lifecycle
equivalence still need further alignment; see the compatibility contract.

## S3 filesystem

Main workers can supply native-shaped `s3FsConfig` with `endpointUrl`, `region`,
`forcePathStyle` and `credentials` when creating a user worker. That function can
then access `/s3/<bucket>/<key>` through Deno and Node filesystem APIs. Credentials
remain in the Go host; the engine receives only an authenticated filesystem channel.

The Go backend implements directory markers, read handles, copy/remove/stat,
multipart uploads, background close and init-time synchronous file APIs. A
private Deno worker carries synchronous RPC without exposing Worker/shared-memory
APIs to user functions. Normal workers do not create that helper thread.
As in native, `sync()` waits for uploaded parts but final publication occurs on
close. Closing a worker cancels its S3 filesystem and explicitly closes idle
HTTP connections owned by that worker, so churn does not wait for the transport
idle timeout to release sockets. The native image has an observed immediate-close/read registration race;
positive final-object fixtures yield before reading. Error/retry/permission and
shutdown equivalence still need broader coverage. See [COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Verification and performance

```bash
TEST_DENO_BIN="$(command -v deno)" go test -race ./...
go vet ./...
go build -o .cache/bin/bench ./cmd/bench
python3 scripts/benchmark.py --rounds 3 --duration 10s
```

Real-engine unit tests require `TEST_DENO_BIN` and the patched
`DENO_COMPILE_CACHE`; without the binary those tests explicitly skip. The Docker conformance suite has semantic assertions as well as response
comparison, including streaming timing and WebSocket frame checks. Tests cover
concurrent worker creation, failure recovery, environment isolation, authenticated
control access, streaming, idle timeouts, ESZIP corruption and unsafe paths.
Additional cases cover native runtime identity, process mocks, filesystem API
restrictions, static snapshots, temporary quotas, external AI inference and shared
outbound trace budgets. Full raw HTTP observations and source hashes are retained.

Results:

- [Comparison report](reports/COMPARISON.md)
- [Frozen networking verification and 60-sample benchmark](reports/COMPARISON-network.md)
- [HTTP/function comparison](reports/functional.json)
- [Docker lifecycle/TLS/ESZIP checks](reports/operations.json)
- [Performance samples](reports/performance.json)
- [Temporary quota defect/fix boundary](docs/TMP_QUOTA.md)
- [Host-memory OOM and recovery evidence](docs/HOST_MEMORY.md)

The benchmark validates every response, alternates execution order, and records
three samples per workload/runtime. It disables user CPU/wall time limits equally
to measure warm throughput without scheduled worker retirement; Docker limits
remain enabled. Cold invocation includes idle-worker cleanup. Measurements are
from a shared host with other containers and are not production capacity or SLO
claims. The archived network benchmark used process-based worker CPU accounting.
The current Docker engine meters active isolate execution; a new complete gate
and benchmark are required before attributing performance to that revision.
## Full-stack parity and 10-hour soak against edge-runtime v1.76.2 (2026-11)

**Setup.** Two Docker Compose stacks on one shared 16 vCPU / 30 GiB host served the same two projects behind the same gateway routes (`/p/<project>/{auth,rest,storage,realtime,functions}/v1`): one built from the Go components, one from the upstream images (GoTrue v2.189.0, PostgREST v12.2.3, storage-api 1.73.0, Realtime v2.111.1, edge-runtime v1.76.2; one process per project where upstream is single-tenant). Both used the same PostgreSQL image (supabase/postgres 17.6.1), the same tenant bootstrap and fixtures and the same per-project JWT secrets. A functional suite of 331 checks per project (supabase-js 2.108, raw HTTP and WebSocket, the AWS S3 SDK, TUS 1.0.0) ran before, every 30 minutes during and after a 10-hour soak; every check records an observation (status codes, error codes, response shapes) that is compared between the stacks. The soak drove identical closed-loop traffic into both stacks (about 340 operations/s and 12.2 million operations per stack: REST CRUD and RPC, Storage upload/download/signed URL/remove, a function calling back into REST, Realtime change events and broadcasts, and a loop over the remaining API surface every ~10 s). Latencies below are client-side through the gateway, p50 unless stated, both projects combined.

**Functional.** 27 Functions checks per project through a platform-style main service (JWT verification, enable flag, version selection by header, per-function env and secret references): a function calling back into REST with the caller's token, anon key accepted, missing/tampered/expired JWT rejected, `verify_jwt=false`, disabled/unknown/badly named functions, CORS preflight without a token, every HTTP method through supabase-js, sub-paths and query strings, text/form/binary/multipart bodies, status codes and headers incl. 204 and HEAD, handler throw/rejection/custom error responses, server-sent events arriving in pieces, 4 MiB request and response bodies, WebSocket upgrade, `EdgeRuntime.waitUntil` finishing after the response, 20 concurrent invocations, and the CPU, memory and wall-clock limits of a 64 MB / 3 s function. All 27 pass; 26 produce observations identical to upstream and one (the function reads the token's `project_ref` claim, which the shared Auth adds) applies only to this stack. The one behavioural difference seen across runs: a request stopped by the worker timeout gets 500 consistently here, where upstream answered 500 or 503 depending on the run.

Fixed in this round (2026-11-07): each compiled user-worker executable embeds the engine (about 137 MiB) and the compiled cache was capped at 768 MiB, so a container serving more than five functions evicted and recompiled one on almost every cold start (1.0–1.6 s). The limits are now configurable: `GO_EDGE_COMPILED_CACHE_MAX_MIB` and `GO_EDGE_COMPILED_CACHE_MAX_ENTRIES` (defaults unchanged); size them for 137 MiB per distinct function a container serves. The comparison ran with 4096 MiB / 32.

**Performance.** 1,187,733 calls of a hot function (REST callback) and 4,426 passes over the other functions in 10 hours (upstream stack: 6,200 — the gap is the cold-start time fixed below); cold-start figures from the 1-hour run after the fix:

| Metric | go-edge-runtime | edge-runtime v1.76.2 |
|---|---:|---:|
| Hot function (REST callback), p50 / p95 / p99 | 9.9 / 15.1 / 24.4 ms | 8.5 / 12.5 / 18.3 ms |
| Cold start, 9 functions in rotation, each 33 s apart | 14–60 ms (1.0–1.6 s before the fix) | 29–30 ms |
| Low-frequency functions (one call per ~10 s), p95 | 24–90 ms (1.4–1.6 s before the fix) | 43–48 ms |
| Function alternating between two versions, p50 | 58 ms (each version is a separate service whose worker is retired before the next call, so nearly every call is a cold start) | 8.9 ms |
| SSE function (5 events, 100 ms apart), p50 | 158 ms | 157 ms |
| `waitUntil` function (800 ms background task), p50 | 1,019 ms | 1,019 ms |
| CPU, two containers (one core = 100%) | 32% (42% before the fix) | 16% |
| Memory per container | 0.8–0.9 GiB with 13 cached executables, bounded by the cache limit (about 400 MiB before the fix, when the cache kept evicting) | 450 → 690 MiB, growing about 20 MiB/h |
| `WorkerAlreadyRetired` answered 500 by a non-retrying main service, 10 h | 53 | 16 |

This runtime retires a worker halfway through its wall-clock limit (every 30 s with the default 60 s); a request that reaches a worker at that moment gets the retryable `WorkerAlreadyRetired` error, which upstream raises as well and which the main service must retry (upstream's example main service does). With a retrying main service both runtimes produced 0 such failures in the 1-hour run. The remaining cost of a cold start is the engine process start plus bootstrap, 15–60 ms against upstream's in-process isolate at about 30 ms.

