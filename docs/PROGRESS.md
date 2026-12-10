# Rewrite progress

The requested full-native-parity goal remains unfinished. The user authorized Go
HTTP/worker/supervision plus independent Deno/V8 processes; the native Supabase
Rust runtime is the comparison baseline only. Native sibling checkout is read-only.
No changes to production, sibling projects, or unrelated containers are needed.

## Current verification (2026-09-22)

- The inline `data:` import-map boundary is implemented for user-worker
  contexts. It supports URL-encoded and base64 payloads, `file://` maps, and a
  URL-encoded base directory. A real Deno/V8 worker regression and the
  native/Go Docker comparison pass; the updated function suite is **108/108
  equivalent**.
- The latest Docker gate passed with status `complete` and **48 completed
  stages** (2026-09-22T23:06:55Z–23:51:11Z). The function/protocol suite is
  **108/108 equivalent** and the S3 contract suite is **17/17 equivalent**;
  current artifacts are [verification.json](../reports/verification.json),
  [functional.json](../reports/functional.json), and
  [COMPARISON.md](../reports/COMPARISON.md).
- The Go image used for the gate and benchmark is `go-edge-runtime:local`
  (`sha256:013428041695252eb15c471b6df3e7b0a17a9f24066b92ff84065552de4673c7`).
  The native comparison is pinned to
  `supabase/edge-runtime:v1.76.2@sha256:edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899`.
- The current 60-sample benchmark had zero response errors. Go/native
  throughput ratios were 0.40–0.73x for ordinary HTTP, 0.44–0.48x for S3
  reads, and 0.96–0.97x for the embedding workload. The Go first user request
  median was 1312.36 ms versus 48.44 ms for native; warm new workers were
  80.57 ms versus 50.85 ms. Full benchmark data is in
  [performance.json](../reports/performance.json).
- CommonJS entrypoints now follow Deno's package boundary and `package.json`
  `main` resolution. The suite covers package-main entrypoints, no-`type`
  CommonJS failure classification, workspace package links, local npm
  `require()`, `require("http")`, and `require()` of an ESM child. The ESM
  `createRequire` regression is guarded by a unit test.
- Managed npm bundling now recovers dependency aliases from direct Deno VFS
  symlinks when package manifests omit the corresponding dependency metadata;
  the omitted-manifest regression is covered by an eszip unit test. Linux
  required loopback policy also rejects IPv4-mapped IPv6 destinations, with the
  rule installed and captured in the Docker probe.
- S3 directory listing now falls back to the requested prefix when a valid
  provider response omits its optional `Prefix` member; the protocol-level
  regression is covered by `internal/s3fs` tests and the refreshed Docker gate.
- Full S3 multipart parts now enter temporary-file-backed background upload
  tasks, matching native's mmap-backed staging instead of retaining every part
  in the Go heap. `Sync`/close join those tasks; upload failures are surfaced
  and abort cleanup is exercised by unit tests. Exact mmap accounting and
  provider scheduling remain compatibility boundaries.
- Recursive S3 deletion now splits prefixes over the provider's 1000-object
  `DeleteObjects` limit. The dedicated Docker probe creates 1001 objects:
  native fails and leaves 1001, while Go succeeds and leaves 0; both buckets
  are cleaned afterward. See [s3-large-delete.json](../reports/s3-large-delete.json).
- The resource probe records the native zero-soft/nonzero-hard boot behavior as
  a known difference: native disarms the POSIX timer while Go enforces the hard
  CPU budget during boot and may retire before dispatch. This is a recorded
  difference, not a gate failure.
- The loopback owner-policy probe now enables IPv6 in its disposable container
  and passes active `::1` plus IPv4-mapped IPv6 rejection checks, in addition to
  the IPv4 and configured-public-port checks.
- The current-image follow-up probes add **20/20** HTTP/2/TLS/backpressure/
  WebSocket cases and **2/2** S3 stream close/reuse runs at 120 iterations with
  no uncaught events; see [HTTP/2 results](../reports/http2-timeout-edges-current.json)
  and [S3 longrun results](../reports/s3-longrun-current.json).
- A watcher oracle probe now matches the native public namespace: `Deno.watchFs`
  and `Deno.FsWatcher` are absent in both runtimes, while the Node watcher
  module remains loadable. Raw evidence is [watcher-current.json](../reports/watcher-current.json).
- This is bounded staging/canary evidence. Full native parity and broad
  production approval remain unfinished; the open contract is tracked in
  [COMPATIBILITY.md](COMPATIBILITY.md).

## Current implementation and evidence

- Go HTTP/TLS server, worker pool and process supervisor; main/user/event engine
  processes, native runtime facade, permissions, request tracing, external AI,
  rate budgets, ESZIP framing/checksums/basic bundling, static snapshots and tmp FS.
- Historical 2026-09-14 snapshot: Docker function comparison reached **92/92**, including Node FS,
  permission facade, typed ONNX, GTE vectors, content/URL session IDs and main
  cleanup. Real-engine/ONNX Docker race tests and **8/8** operations checks passed.
  Output: `reports/verification-inference-final.log`.
- Historical 2026-09-14 snapshot: the benchmark completed **48 samples**, three
  rounds per runtime for hello (1/16), JSON (16), crypto (16), binary (8), cold
  start (1), and local embeddings (1/4). It restarts both containers once before
  measurements, retains disk caches and retires idle workers between samples.
  **Zero response errors**. Go/native median RPS ratios: hello 0.66/0.33,
  JSON 0.41, crypto 0.36, binary 0.63, cold 0.67, embeddings 0.96/0.92.
  This image is `sha256:a4b0eac35899cf28d6470d69e744cf97a504295061ef0e380fbbfa49764b4b69`.
  Full artifacts are archived with the `-inference-92` suffix before the next
  implementation change; do not attribute these measurements to later images.
- The earlier full benchmark belongs to the prior 66-case duplex image,
  `sha256:0feec0491687c7b6118bd579b79eab117f2563dd5bb4aa7afd224eeaf9665c0e`.
  **36 samples, zero Go/native response errors; median Go/native throughput
  ratios 0.33x–0.71x.** Preserve this as historical evidence, not a measurement
  of later image changes. Copies: `performance-duplex-66.json`,
  `environment-duplex-66.json`, `COMPARISON-duplex-66.md`. Report generator checks
  the current image against the benchmark image and flags a mismatch.
- Host real-Deno tests passed for descriptor quota, common filesystem routes,
  permission denial, and prevention of internal filesystem reinitialization.
  The final complete Docker race suite also passed.

## Important implementation findings

- Deno 2.1.4 Node FS polyfills mostly call the public Deno API already. Preserve
  those builtins, native validation and blocklists. The former custom promise
  implementation was replaced with targeted adaptations for descriptor writes,
  FileHandle.write, Node streams, cp and lutimes. Default/CommonJS exports are
  patched; named ESM exports use generated import maps. Exhaustive npm-ESM and
  direct-op/permission coverage remains to be established.
- Node FileHandle/stream writes can bypass an instance-only Deno FsFile wrapper.
  Track descriptor capabilities and intercept those write routes as well as
  prototype-backed FileHandle.writeFile. Streams receive adapted fs operations.
- Internal quota capabilities are passed directly between the two initializers;
  they are not exported to user imports. Both filesystem initializers reject
  repeated initialization. Regression explicitly imports the internal modules
  and verifies it cannot reset the FS or disable the quota.
- Native permissions.query/request/revoke report granted and share cached
  PermissionStatus objects. Underlying engine env denial still applies; the
  facade never grants actual engine capabilities.
- Native FsFile.writable rejects through `writer.closed` but resolves the
  overflowing `writer.write()` and leaves the file below quota. The former Go
  stream actually wrote past quota. Native copyFile/cp check quota without
  incrementing usage. Go fixes both confirmed defects; Docker differences and
  equivalent recovery controls are reported separately.
- Generated physical/source paths can differ from native virtual module paths;
  retain raw errors, and only normalize documented backend-specific path text.

## Previous HTTP/performance diagnostics

- TCP_QUICKACK after upstream reads fixed a confirmed delayed-ACK/Nagle stall.
  It improved single-concurrency hello from roughly 80–100 to 590–660 RPS.
- A later pre-duplex benchmark had one Go binary EOF. Full raw 36-sample evidence
  remains `performance-before-duplex.json` / `COMPARISON-before-duplex.md`.
  One recovered error sample lacks resource snapshots; that absence is explicit.
- Separate event-worker stress reproduced truncation, without worker retirement.
  Go HTTP/1 unread-body draining could race proxy upload. EnableFullDuplex and
  a raw-TCP regression now require response progress before upload completion.
  Native UserWorker.fetch itself waits for upload completion before returning;
  bootstrap follows that ordering. Worker ready/address publication uses sync.Once.
- Corrected diagnostic stress saw 28,151 responses/60 seconds/zero errors, but a
  concurrent protocol probe replaced its worker partway through, so it is only
  supporting diagnostics. The subsequent controlled 36-sample benchmark had zero
  errors. All temporary stress containers have been stopped.
- Native `new Response(req.body)` directly echoed only the first chunk in an
  exploratory probe; Go returned both. Raw failed probe remains
  `functional-native-direct-stream-probe.json`; it is not counted as parity.

## Next scope

The full acceptance list is [COMPATIBILITY.md](COMPATIBILITY.md). Remaining work
includes complete S3 error/retry/shutdown semantics, adversarial FS/module/permission isolation, exact CPU/memory and
lifecycle accounting, ESZIP npm/VFS/workspace/static metadata and decorators,
remaining ONNX contracts, complete networking attribution/telemetry, HTTP/2 and more
WebSocket/timeout/inspector/shutdown cases. Do not mark full parity complete.

Read-only exploration:
- Native ONNX installs Symbol.for("onnxruntime") with Tensor/InferenceSession.
  This is implemented using the independent Microsoft C library, described below.
- Native S3 is mounted at `/s3` with camelCase S3FsConfig, static credentials,
  endpointUrl/region/forcePathStyle/retryConfig. Source is
  `../edge-runtime/crates/fs/impl/s3_fs.rs`; directory markers, multipart/background
  flush and FileHandle behavior require implementation, not just object CRUD.
- Native custom_module_root appears only in forwarding structs; no consumer was
  found. Do not invent semantics. low_memory_multiplier has actual near-heap-limit
  behavior and is not equivalent to Go process RSS monitoring.

## Local operation

```bash
TEST_DENO_BIN="$PWD/.cache/bin/deno" \
TEST_ONNX_LIB="$PWD/.cache/onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1" \
GOCACHE="$PWD/.cache/go-build" GOTMPDIR="$PWD/.cache" \
GOMODCACHE="$PWD/.cache/mod" go test -race ./...
```

The shared /tmp tmpfs is nearly full; use the ignored repository caches above.
Compose project `go-edge-parity` owns Go port 19080 and native port 19081, each
2 CPU/1 GiB/256 PIDs. Do not clean unrelated caches/images/containers. No agent
delegation is authorized. No repository commits or pushes have been made.

Goal tool anomaly: get_goal reported externally `blocked` even though this run
never called update_goal(blocked) and implementation can continue. The interface
has no resume operation. Do not fabricate a blocker or mark the goal complete;
continue the authorized rewrite.

## ONNX and gte-small continuation

- ONNX runtime-backed Go/C API adapter is implemented in `internal/inference`.
  It directly loads Microsoft ONNX Runtime **1.20.1**; it does not use Supabase's
  Rust executable. Microsoft upstream archives are SHA-256 pinned in
  `scripts/install_onnx.sh` for x64/aarch64; Docker builds with CGO and ships the
  library, MIT license, third-party notices and system CA bundle.
- Authenticated engine RPC installs Symbol.for("onnxruntime") Tensor/session
  APIs. Numeric and string input buffers, dynamic output shapes, concurrent
  sessions, malformed models, shape validation, cancellation and manager cleanup
  are implemented. CGO-disabled builds explicitly reject local inference.
- Completed Docker gate reached **80/80** functions + **8/8** ops + real-ONNX and
  Deno race tests (`reports/verification-onnx.log`). No later benchmark yet.
- gte-small is now implemented with Go WordPiece/Bert tokenization and the same
  upstream ONNX model. It uses max length 512, minimum padding 128, special tokens,
  mean pooling with attention mask and full flattened-vector L2 normalization.
- Initial nine-case native/Go comparison matched eight cases within ~1e-7.
  The control-character case differed; fixed by dropping control characters
  before whitespace normalization, as BertNormalizer does. The failed probe is
  retained as `reports/gte-probe-initial-controls.json`.
- The complete GTE gate passed **89/89**, followed by the latest **92/92** gate
  with caching and cleanup. The nine GTE cases compare every element within 1e-6;
  their maximum absolute delta was 1.1875915539860671e-7 in the latest gate.
- Cached local development assets (ignored): `.cache/gte-small.onnx` SHA-256
  `398a29991324e0b383afa13375d681ced3079c83e097fb1ebd9290d7498523b3`, tokenizer
  `.cache/gte-tokenizer.json` SHA-256
  `da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0`.
  `TEST_ONNX_LIB=$PWD/.cache/onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1`
  plus TEST_GTE_MODEL/TEST_GTE_TOKENIZER enables the full local model test.
- EdgeRuntime.ai.tryCleanupUnusedSession returns Promise<bigint> in main only.
  Go tracks each worker's model ownership, releases ownership on exit and cleans
  unused sessions. EXT_AI_CACHE_DIR caches model/tokenizer bytes with XXH3
  checksums, repairs corruption and preserves native path layout. URL session IDs
  use the exact fxhash 0.2.1 string algorithm; raw bytes use XXH3. Unit tests
  exercise disk corruption and two-owner retention; Docker checks IDs and cleanup.
  The initial mismatching fxhash probe is retained in
  `reports/functional-ai-cache-initial-fxhash.json`.
- ONNX open gaps: full URL canonicalization, complete resource/lifecycle and
  output/GPU/error/large-model contract.
  Current RPC caps models/output tensors at 256 MiB. Native string/f16 outputs
  have TODO/panic paths; do not reproduce a process crash just to mimic them.
- Native Supabase.ai.Session is installed for **all** worker kinds; main cleanup
  API belongs to **EdgeRuntime.ai**, not Supabase.ai. Source namespaces.js confirms
  this. Do not accidentally remove Supabase.ai.Session from main.

## Inference CPU accounting continuation

- Native `crates/base_rt/src/lib.rs` measures thread CPU around blocking inference
  and reports it on scope completion. Implemented the same scope boundary using
  Linux CLOCK_THREAD_CPUTIME_ID and Go LockOSThread; ORT uses one intra-op thread.
  GTE includes tokenization/pooling without double-counting nested ONNX Run.
  Downloads and session initialization remain outside the scope.
- Worker accounting adds its accumulated inference nanoseconds to Deno process
  CPU for soft/hard limits, per-request baselines and Shutdown events. This still
  does not make Deno process CPU equivalent to native active-isolate CPU.
- Real-ONNX and runtime host race tests passed. New tests check nested scopes,
  exclusion of sleep/other-thread CPU and independent session-owner accounting.
  A cancelled request also cannot reacquire ownership of a cached model.
- Native and Go continuous GTE probes both returned WorkerRequestCancelled with
  a 300 ms CPU limit. Added a Docker case that warms the model, runs the budget
  probe, then verifies inference in a replacement worker and general health.
- Completed full gate: `reports/verification-inference-cpu.log`,
  **93/93** functional cases + **8/8** ops + Docker race tests. No performance rerun in this
  gate; the report must identify the historical 92-case image until refreshed.

## S3 continuation and current verification

- Implemented `internal/s3fs` using Go AWS SDK S3 v1.88.4, with native-shaped
  configuration, explicit credentials, endpoint/region/path-style, retries and
  reconnect mode. Handles implement read state, buffered multipart writes,
  background finalization, file stat, directory markers/listing, copy and removal.
  Full multipart parts now enter bounded background upload tasks and `Sync`/
  close join those tasks; the per-handle staging buffer remains bounded at 5 MiB.
  Native uses temporary mappings and can retain more queued parts, so exact
  queue depth and storage accounting remain separate boundaries.
- Go hosts authenticated `/s3` RPC. Worker credentials are removed from engine
  configuration, and handle lookup is local to the authenticated worker. A private
  Deno Worker/SAB channel implements init-time synchronous calls while public
  Worker/shared-memory APIs remain blocked. All initializer paths are sealed,
  including workers without S3; a real-Deno regression covers both configurations.
- Deno file objects use native FsFile constructor identity with virtual RIDs.
  Prototype methods and readable/writable streams dispatch to private handles.
  Node read/write/readv/writev/close, FileHandle and stream paths have additional
  dispatch because native Node descriptor APIs otherwise call Deno ops directly.
- Standalone native/Go S3 suite passed **12/12**: initialization sync APIs,
  basic text/stat, directory tree, encoded-key copy, handle lifetime/sync,
  Deno streams, Node promises/FileHandle/numeric descriptors/streams, errors, and
  byte-validated **6 MiB and 50 MiB multipart objects**. Host real-S3 and engine
  race tests also passed. `reports/s3-node-probe.json` records this gate.
- Native immediate close/read occasionally returned NotFound before its deferred
  task was registered. The positive final-object fixtures yield first; exact
  registration timing is still an explicit gap. Initial raw probe is
  `reports/s3-first-probe.json`. `s3-node-initial-probe.json` records the descriptor
  failures before adaptation and one corrected harness assumption about the
  native promisified read return shape.
- Dedicated local MinIO is `go-edge-parity-s3-1`, port **19082**, 1 CPU/512 MiB,
  image `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` digest
  `sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e`.
  Buckets `edge-parity-go`/`edge-parity-native` contain only test fixtures. The
  `s3` Compose profile owns this service. No AWS provider or unrelated container
  was used. Test-owned unit buckets are created and removed by the Go race suite.
- `cmd/s3-fixture` creates the two local buckets for repeatable verification.
  `scripts/verify.sh` now starts the S3 profile, connects test containers to its
  network, runs actual S3 race tests and `compare_s3.py`, then records evidence.
- Full verification completed successfully: `reports/verification-s3-final.log`,
  Docker races, **93/93** core functions, **13/13** S3 cases, **8/8** operations,
  and **60/60** benchmark samples with zero request errors. Three rounds of ten
  seconds include S3 8 KiB reads at 1/8 concurrency. All six evidence/report
  files are archived with `-s3-106` suffix; runtime image is
  `sha256:3fea59df80558ba8d7496a1adcf3fb4786f46f5fc93b3e73a3e03622c02876ea`.
  Source freeze has ended. Later source changes require renewed function gates;
  this benchmark remains evidence for its recorded source/image only.
  Median Go/native RPS ratios: HTTP 0.32-0.66, cold 0.65, GTE 0.93-0.98,
  S3 reads 0.23-0.31. This is an incomplete-parity baseline, not goal completion.
- Benchmark S3 data is created during worker boot; timed requests only read and
  validate it. MinIO CPU/memory snapshots are separate from runtime resources.
  Other cases remain hello 1/16, JSON 16, crypto 16, binary 8, cold 1, GTE 1/4.
- Remaining S3 scope includes exact background scheduling, interrupted/retried
  reads, failed multipart cleanup, more permissions and Node argument/FileHandle
  variants, large batch deletion, provider validation and shutdown resource
  accounting. The private sync bridge also has an additional 120-second timeout.
- Another high-priority read-only finding for **after benchmark**: bootstrap
  currently calls mutable global JSON.stringify/TextEncoder.encode for private
  stdout frames containing `config.token`, and mutable Headers/Request methods
  before stripping private auth headers. A user-installed monkeypatch may observe
  those private values. Add real-engine/native probes that report only a leak
  boolean (do not print tokens), then capture needed constructors/getters/methods
  before user import and use null-prototype private payloads to avoid inherited
  Object.prototype.toJSON. Do not freeze public globals. Audit raw request getters,
  header iteration, auth checks, inference/outbound RPC serialization and logging.
  This is an unverified code-review finding, not yet an executed exploit result.
- The first combined gate stopped at 9/12 S3 cases due to the newly added
  benchmark branch being accidentally placed inside the fixture's error helper.
  Both runtimes returned ReferenceError; independent expected values correctly
  rejected that result. Fixed the fixture scope and added the actual benchmark
  binary-read endpoint to the functional suite (13 cases). Raw failure is
  `reports/s3-fixture-scope-error.json` / `verification-s3-fixture-error.log`.
  That failed gate passed the 93 core functions and Docker race suite, but did
  not run operations or benchmark; do not count it as a completed combined gate.
- During read-only review while the corrected 60-sample benchmark runs, found
  another handle-lifecycle gap to fix **after sampling**: Deno FsFile's native
  `[Symbol.dispose]` calls `core.tryClose(rid)` directly, bypassing the Go virtual
  RID adapter (and tmp tracking cleanup). Add native comparison for `using`/
  explicit disposal and closed-handle behavior, and dispatch disposal through
  the private handle map. Also inspect `isTerminal`/`setRaw` and additional Node
  FileHandle methods. Reference `.cache/deno-30-fs.js` lines 675-711, exact Deno
  2.1.4 upstream. Do not edit code/fixtures or run probes during measurement.
- Exact upstream Node FileHandle source is now cached at `.cache/node-fs-handle.ts`
  (`ext/node/polyfills/internal/fs/handle.ts`, Deno v2.1.4). It exposes only
  read/readFile/write/writeFile/close/stat here; the S3 adapter currently adds
  readv/writev methods unconditionally. Remove those extra handle methods unless
  present in the original interface, and route `promises.fstat` for virtual FDs.
  Native Node `fs.readv/writev` functions still need their descriptor adaptation.
- `.cache/node-fs-stat.ts` contains exact Deno 2.1.4 Stats/BigIntStats conversion;
  fstat adapter should preserve these prototypes/date/null/bigint fields. The
  original FileHandle `readFile/writeFile` delegate to `fs.promises`; compare
  them as well. Do not claim all modern Node FileHandle methods exist in 2.1.4.

## Read-only ESZIP next-step findings

- `.cache/eszip-v2.rs` is the already downloaded exact format reference. Header
  frame kind 2 maps bare npm package requests to package indices; current Go
  parser discards these mappings. NPM section is a sequence of big-endian length
  prefixed package IDs, dependency counts and name/index pairs. Serializer is
  around lines 1219-1255; parser around 1741-1820. Preserve root mappings when
  adding npm extraction/marshalling; validate every dependency index.
- `../edge-runtime/crates/deno_facade/metadata.rs` defines repr(C) rkyv Metadata
  with entrypoint, workspace-resolver JSON bytes, npmrc scopes, static specifiers,
  virtual_dir, CA options and node_modules JSON bytes. Existing Go handles only
  a minimal 120-byte root with entrypoint. VFS types are in
  `crates/fs/impl/virtual_fs.rs` around 394-480: directory name/entries, enum
  Dir/File/Symlink, file key/name/offset/len. Actual file bytes are `vfs://N`
  opaque ESZIP modules. Native managed npm VFS flattens to
  `node_modules/localhost/<package>/<version>`; see deno_facade/eszip/vfs.rs.
- Potential independent-engine packaging route: decode native VFS and snapshot,
  materialize a confined node_modules graph and use Deno manual/BYONM resolution.
  Must prove offline native-produced npm execution and preserve static package
  assets; do not just allow network fallback and label it bundled parity.
- For decorator/transpilation parity, inspect Deno CLI `cache --no-check` emit
  output rather than assuming Go esbuild can emit TypeScript decorator metadata.
  Exact sibling `deno/cache/emit.rs` documents emitted JS plus final
  `// denoCacheMetadata=...` line, under `gen/file/<absolute source path>.js` for
  local URLs (`deno/cache/disk_cache.rs`). A fresh private DENO_DIR may allow
  retrieving the independent engine's compiled JS without executing the module.
  This has not been prototyped; do so only after benchmark completes.

## Private bridge and file disposal follow-up

- The private builtin-override probe confirmed all five original exposure paths
  on the measured Go image, with no exposure on native. It only records flags,
  never credential values: `reports/bridge-isolation-before.json` and host log.
  Bootstrap now captures encoding, JSON serialization, raw Request accessors,
  header iteration and WeakMap methods before user import; credential-bearing
  private records have null prototypes. The expanded seven-path real-Deno race
  regression passes. Node raw-socket/HTTP hooks and legacy raw connections still
  need separate adversarial treatment; this is not complete sandbox proof.
- Native S3 `using` finalizes pending writes, while the old Go disposer bypassed
  its virtual RID and lost publication. Disposer dispatch and idempotent repeated
  disposal are implemented, plus native's no-op setRaw behavior. Node FileHandle
  readv/writev are no longer added when the engine does not expose them.
  Direct native/Go probes established that existing FileHandle stat/readFile/
  writeFile and callback/sync fstat already work, including BigIntStats; no
  speculative stat adapter was needed. Raw probe: `s3-dispose-handle-before.json`.
- Host `go test -race ./...` passed with real Deno/ONNX/local S3. The first Docker
  gate failed because its test stage omitted the new bridge fixture; Dockerfile
  is corrected. Failed gate retained as `verification-bridge-dispose.log`.
  Rerun the gate after subsequent changes; do not count the failed Docker test.
- A compile-only Deno experiment confirms `deno cache --no-check --config ...`
  emits JS with legacy decorator design metadata into DENO_DIR/gen without
  executing a module that deliberately throws. Omitting explicit config when
  the caller cwd differs chooses proposal decorators instead. Private probe
  files are under `.cache/transpile-*`. Bundler integration is not done yet.

## Compiler and bridge gate completed

- `reports/verification-compiler-bridge.log` passed Docker real-Deno/ONNX/S3
  races, **95/95** core contracts, **16/16** S3 contracts and **12/12** operations.
  Host race suite, `go vet ./...` and CGO-disabled command builds also passed.
- Go runtime image: `sha256:ff9102831624a97f5187ee737e27585c9efbfc77a786400a0820ff7c7f71aaaa`.
  Test image: `sha256:9a8af6c004b3422414934892215a3c17347f531b53cc41c1724689f57d480d1e`.
  Evidence is archived with `-compiler-111` suffix. No new benchmark was run;
  report explicitly identifies the earlier measured image from the 60-sample
  S3 baseline. Full goal remains unfinished.
- Bundler now uses independent Deno compile-only emits, config discovery from
  entrypoint cwd, strips cache trailers, packages maps and restores them on
  extraction. esbuild dependency removed. Real-engine regression deletes source
  before offline execution. Native/Go bundles containing legacy decorators,
  design metadata and configured JSX execute successfully in both runtimes.
- The expanded mixed S3 async/sync case timed out on native after the ordinary
  reuse sequence, while a force-created worker passed. Debug stages reached
  after async BigInt stat; added a callback-stat stage to distinguish callback
  from sync fstat. Native `S3Object.stat_sync` joins a thread that invokes
  `IO_RT.block_on` on its existing client; a connection driver on the blocked
  worker is a candidate cause, not yet proved. Do not reproduce a deadlock in Go.
  Positive suite now verifies sync fstat/BigIntStats during initialization and
  async FileHandle operations during reuse; original diagnostic is opt-in with
  `case=node-handle-extra&sync=1&debug=1`. Raw failed suite is
  `s3-bridge-dispose-probe.json`, sequence log `s3-native-sequence-debug.log`.
- Next: native npm ESZIP root snapshot and rkyv VFS decoding, confined offline
  materialization and source-independent execution evidence. Rust compiler is
  absent on host. Metadata root remains 120 bytes; VirtualDir option starts at
  root+52 and directory payload at +56 (derive layout to validate against native
  artifact). Never label registry fallback as offline bundle support.

## NPM offline implementation in progress

- Native `ms@2.1.3` ESZIP is preserved in testdata. Parser now retains type-2
  npm root mappings and validates package/dependency indices; marshal preserves
  those roots. `VirtualFileSystem` decodes validated native rkyv directory/file/
  link records and rejects out-of-bounds pointers, duplicate paths and shared
  recursive entries. Native VfsEntry is 40 bytes, directory payload at +4,
  file payload at +8 (key, name, offset, len). File contents are individual
  opaque modules; aggregate offset does not slice each module's data.
- Managed cache VFS materializes into a confined manual node_modules graph with
  exact root aliases and per-package dependency links. Go workers no longer
  reject all npm snapshots; bundled workers use --no-remote. Empty-cache,
  --cached-only execution passed and real Go Worker native npm tests passed,
  including transitive debug->ms and two ms versions.
- Go bundler now packages managed npm cache files and dependency/root frames,
  and encodes native VFS metadata. A **Go-produced** npm package executed in
  pinned **native Docker with --network none and no source mount**. Evidence:
  `npm-go-to-native-aligned.json`. First two metadata attempts failed native
  rkyv validation (`npm-go-to-native-first.json`, `...-second.json`); the empty
  static vector needed a correctly ordered, 4-byte-aligned pointer even at
  length zero. A 1..32 entry-length regression covers this boundary.
- `cmd/probe` is a static HTTP assertion client for containers without shells.
  Operations now includes eight offline npm producer/consumer checks (single
  package and transitive/multiple-version graph). Verify produces all archives.
- The initial NPM gate failed on a test assumption: debug@4.3.4 enabled is
  undefined here, so both native and Go omit it from JSON, rather than false.
  Raw native/Go source agreement is `npm-graph-source-probe.json`; expected
  values are corrected without changing function or runtime behavior. Failed
  host/Docker logs are retained.
- Gate completed successfully: `reports/verification-npm-offline-final.log`
  and `host-npm-offline-final-race.log`. **96/96 core, 16/16 S3, 20/20
  operations** passed, including all eight network-none/source-absent npm
  producer/consumer combinations. Docker races use real Deno/ONNX/S3; host
  races and vet also passed. Evidence archived with `-npm-112` suffix.
  Go image: `sha256:385fe16f2c97d18286087329142411af8b624397a53732ab193d065ca19f6735`.
  Benchmark remains the earlier 60-sample image; report marks this difference.
  A task-owned `go-edge-parity-go-build` Docker volume now caches compilation;
  actual race tests use -count=1, so cached compilation does not skip execution.
- Remaining npm work: peer-context/copy-index layouts, BYONM/workspace metadata,
  bare package.json dependency/import-map roots, complete aliases, symlink
  encoding, package asset filesystem semantics, optional/system packages and
  credentials/registry variations. Fresh bundler cache still needs registry
  connectivity during production, while offline consumer checks forbid it.

## Package resources and file URL boundary

- User workers now expose managed npm package assets through Deno/Node reads,
  normalized VFS path metadata and sorted directory listings. Package roots
  remain inside the worker cache/node_modules tree, with canonical symlink
  boundary checks. Initial missing embedded-module integration was fixed before
  continuing; targeted real-engine tests passed.
- Read-only virtual FsFile handles implement read/seek, stream cancellation,
  BYOB/EOF and disposal. Native write/create open flags do not grant writes;
  stat/write/sync/lock/truncate operations return native NotSupported classes.
  Private real file descriptors remain inaccessible through public handles.
- A bounded native probe confirmed that VirtualFile.read_file ignores its
  offset. Native repeated reads return the file prefix, including after EOF.
  The initial unbounded Response(file.readable).json() diagnostic exhausted the
  native 1 GiB container twice (OOMKilled=true, exit 137, at 07:59:58 and
  08:00:44 UTC). The diagnostic is now bounded and stored in
  `npm-file-handles-native-bounded.json`. Go retains correct EOF/seek behavior;
  this difference is recorded, not counted as parity. The native source is
  crates/fs/impl/virtual_fs.rs:447 and :608. No unbounded native stream probe is
  part of verification.
- file:// fetch now uses captured virtual-filesystem reads for user workers,
  preventing raw engine file reads from exposing service source files.
  The pinned Deno response own-symbol representation preserves native basic
  type, URL, immutable headers and clone behavior. Abort, empty BYOB reads,
  static snapshots, tmp/npm/S3 reads and source denial have native oracle
  evidence. Captured Request/path methods and own-property static lookup also
  resist the tested public-builtin and prototype changes.
- `file-assets-docker-probe.json`: four new Docker groups agree. Host real-engine
  ONNX/S3 race suite and vet passed. Full Docker verification is in progress.
  The new known_differences.py records bounded EOF and bare-require differences
  separately from positive passes. Benchmark resume now validates MinIO image
  and limits as well as both runtime images, duration and rounds.
- Full gate completed: `verification-file-assets-final.log`, **99/99 core,
  17/17 S3, 20/20 operational checks**. Docker real Deno/ONNX/S3 race tests
  passed with -count=1. Two bounded known differences remain separately
  recorded. Evidence archived with `-assets-116` suffix. Runtime image:
  `sha256:b4db5d01a892bccf081b175900d7ccc587d3fa0d6b7c01cf08ac65961fdc283c`.
  First full attempt was 98/99 because prior diagnostic entrypoint worker state
  survived an unchanged Go image while only native restarted. The harness now
  restarts both containers and creates a fresh asset worker. Failure evidence:
  `verification-file-assets.log`, `functional-file-assets-initial.json`.
  A fresh 60-sample performance comparison of this image is starting.
- Fresh benchmark finished: **60/60 samples, 3 rounds, 10 seconds each, zero
  request errors**, `benchmark-assets-116.log`. Full report and raw performance
  archived as `COMPARISON-assets-116.md` / `performance-assets-116.json` for
  image b4db5d01a892. Median Go/native throughput ratios: Hello c1 .651, Hello
  c16 .328, JSON .380, crypto .357, binary .619, cold .633, GTE c1 .970/c4 .929,
  S3 c1 .337/c8 .227. This image has no measured throughput advantage. Pending
  static ESZIP implementation changes were written during the run but were
  not built or executed until measurement ended; both measured images remained
  unchanged. Subsequent code/image changes require separately identified data.

## Next contract audit (source findings, not implemented yet)

- Native server termination is ordered: pool, then main, then event worker
  (`crates/base/src/server.rs:134`). Go currently stops a map of all workers
  together, so queued shutdown events can be lost. Native EventManager accepts
  only one outstanding read across instances; a concurrent call returns
  "events worker receiver not available" (`ext/event_worker/lib.rs`). Go's
  current event RPC permits concurrent reads. Both require targeted lifecycle
  probes and implementation work.
- Native `event-worker-exit-timeout` is parsed and stored, but the pinned source
  has no consumer of that field; managed supervision uses a separate 15-second
  warning rather than that configurable hard deadline. Do not invent native
  behavior from CLI help alone. `events-entrypoint`, optional TLS/inspector
  syntax, static CLI inputs and configured beforeunload ratios remain gaps.
- Native static ESZIP assets are kind-3 `static:<relative-or-absolute-path>`
  modules listed in Metadata's Vec<String> at root+44. Their data is separate
  from code modules and npm VFS files. User StaticFs resolves relative reads
  against the entrypoint's parent; main/event use DenoCompileFileSystem.
  Current Go extraction still rejects the static: scheme. Adding the frame
  alone is insufficient: runtime lookup, extraction collisions, percent-encoded
  paths and source-absent user-worker cross-execution need an oracle and tests.
- Static metadata reader/writer, bounded opaque-file collection, separate
  resource extraction and bundle --static wiring are now in progress. Four
  metadata/extraction validation tests passed after the benchmark. User-worker
  static lookup uses the extracted entrypoint parent, with an archive namespace
  preceding the virtual /tmp mount for physical extraction URLs. Full runtime
  and native producer/consumer validation are still pending.
- Static user-worker interoperability probe passed all **eight** combinations:
  native/Go producers, native/Go consumers, plain static resources and combined
  npm+static VFS metadata. Every consumer used --network none, no function
  source mount, and a bundled trusted runner that passes the artifact to a
  user worker. This specifically exercises restricted StaticFs behavior;
  main workers use a different filesystem in native. Evidence:
  `operations-static-probe.log` (28/28 operations),
  `native-static-user-offline.json`. Both native-bundle and Go-bundle real-worker
  tests passed with nonexistent/deleted original source paths. A full gate of
  this newer image is now running; its code differs from the b4db performance
  image, which remains separately archived.
- Static full gate passed: **99/99 core, 17/17 S3, 28/28 operations**, plus
  host and Docker real-engine race suites and vet. Evidence archived with
  `-static-eszip` suffix; runtime image
  `sha256:9f9f7b80d232e5587c97e4eb2835dbbbe9d59e3a04a3736a95927ca3c0ce06b6`.
  `verification-static-eszip.log`, `host-static-final-race.log` retain checks.
- A bounded event lifecycle oracle now confirms two additional implementation
  defects: Go emits an extra UncaughtException after supervisor CPU termination,
  and immediate server shutdown drops delayed event handlers. Native emits
  Boot/Shutdown and drains EventManager to Done; Go loses both in the delayed
  shutdown case. Raw evidence: `lifecycle-before.json` / `.log`, using separate
  temporary Docker containers and synthetic functions. Fixes are pending.
- Event fixes are implemented: an unbounded FIFO replaces the dropping 4096-slot
  queue; user/main/event termination is ordered; EOF is sent only after producers
  finish; pending preparations are cancelled and joined before state removal.
  Process startup is published under the manager lock, and Close is idempotent.
  EventManager rejects concurrent reads across instances and timestamps accepted
  events with native millisecond ISO formatting.
- CPU and delayed-shutdown Docker probes initially passed after that change
  (`lifecycle-after.json`). A further waitUntil probe then found Shutdown was
  delivered before the final Log; native orders Boot, Log, Shutdown. Evidence:
  `lifecycle-background-before.json`. Shutdown delivery now occurs in the
  process reaper, after output and background cleanup. Unexpected user failures
  still emit UncaughtException; supervised exits do not. Cancellation messages
  now match "request has been cancelled by supervisor".
- Host real-engine races passed (`host-events-final-race.log`); targeted tests
  include 10000-event FIFO drain, concurrent production/consumption, cancellation
  during startup, delayed handlers, final log ordering and a real unexpected
  exception. The first exception test incorrectly treated ordinary Log records
  as lifecycle failures; its assertion now checks Boot/UncaughtException while
  allowing the engine's diagnostic Log events. A full Docker gate, including
  six CPU/shutdown/waitUntil lifecycle cases, is running. CLI signal exit codes
  remain different (native 15, Go 0), explicitly retained by the probe rather
  than counted as equivalent.

- Event full Docker gate passed: **99/99 core, 17/17 S3, 28/28 operations,
  6/6 lifecycle probes**, plus Docker real-engine race tests. Evidence:
  `verification-events.log`, `lifecycle-functional-events.json`; reports archived
  with the `-events` suffix. The existing 60-sample performance report uses the
  earlier assets image and is explicitly not a measurement of this event change.
- A separate module-boundary oracle found variable dynamic JSON imports bypass
  native's declared graph: native rejects an unlisted local file with TypeError,
  Go loads it. Literal JSON imports pass both. Evidence:
  `module-boundary-before.json`. Loader boundary work is now in progress.

- User execution now uses an independent Deno 2.1.4 standalone image prepared by
  Go (compile --no-code-cache), with no native Supabase backend and no source-run
  fallback on preparation failure. Local/remote module snapshots survive source
  changes. Main/event workers still use the CLI loader. This increases cold-start
  time and disk use; earlier benchmark results do not describe this implementation.
- Raw standalone loading alone was insufficient: its host-file fallback allowed
  dynamic imports of a newly written physical temporary file, and absolute engine
  import-map targets instantiated a second, uninitialized Node FS module. The
  initial failures are preserved in `compiled-initial-race.log` and
  `compiled-module-graph.log`. Go now enumerates compile-only graphs, generates
  relocated exact file entries and blocks file:/// fallbacks in all scopes.
- The immutable graph test now covers changed local JSON and remote code, variable
  imports of declared files, missing/physical-temp/HTTP/blob rejection, and data
  URLs. No request reaches the unlisted remote path. Existing initializer sealing
  checks now test relocated modules and rejection of original host module URLs.
- Host real-engine race suites passed (`host-compiled-race.log`). A Docker oracle
  passed the expanded module-boundary contract and retained the bounded npm handle
  contracts (`compiled-docker-probes.json`). A full Docker gate is running.
- Docker now includes Deno's pinned standalone archive for offline worker startup:
  upstream SHA-256 files verified amd64 6be472e6... and arm64 b81a5350... . The local
  architecture executed here remains amd64. User inspector support is currently
  rejected by this engine path; exact inspector, Node-loader and all permission
  combinations remain open requirements.

- Compiled-worker Docker gate completed: **100/100 core, 17/17 S3, 28/28
  operations, 6/6 lifecycle cases**, plus real-engine race suites. See
  `verification-compiled.log` and `*-compiled.json` snapshots. No current compiled
  performance claim yet; the benchmark report still contains an older engine path.
- Review found an existing supervisor epoch issue amplified by compilation:
  beforeunload/half-life retirement used time since preparation, while the hard
  wall deadline used readiness time. Module preparation must not prematurely
  consume the running worker's idle retirement threshold. A regression/fix is next.

- The preparation/lifetime regression now passes: delayed graph fetching and
  compilation do not trigger half-life retirement before a worker is used.
  Supervisor alerts and the hard wall deadline share the readiness epoch.
  This does not yet implement native supervision of all top-level module work.
- Function env variables previously reached exec itself. A bounded nonexistent
  LD_PRELOAD canary appeared in the ELF loader's stderr (`env-reserved-before.json`),
  although both runtimes returned the same API values. Variables now travel over
  bootstrap stdin and populate the permitted engine environment after startup.
  A real-worker regression requires correct Deno/Node values and no ELF-loader
  message. Existing env-denial tests still pass.
- The updated full gate passed **101/101 core, 17/17 S3, 28/28 operations,
  6/6 lifecycle probes** and Docker races. `verification-compiled-final.log`
  now continues into the 60-sample benchmark. Frozen measured Go image:
  `sha256:c38a6bf0bd928e3db2cd7ef4e8337b6d3e1fdf98afa74deee7fa7973c840765e`.
- During measurement only source editing and reading continues; no builds/tests
  or new containers are run. Pending CLI changes are therefore NOT part of that
  image: optional TLS/inspector syntax, events-entrypoint, configured beforeunload
  ratios, explicit startup rejection of unavailable standalone inspectors, and
  native SIGINT/SIGTERM exit codes. Parser/signal/runtime tests are written but
  must run AFTER the benchmark. Main bind-mounted benchmark fixtures stay fixed.
- Possible future cold-start work needs an experiment after measurement: whether
  Deno standalone permission metadata keeps relative read/write paths relative
  to execution cwd. If so, a compiled template might be reusable across workers
  without broadening filesystem permissions. Do not assume this works or cache
  templates without source/import-map/permission invalidation and isolation tests.

- The compiled-118 benchmark completed: 60 samples, zero response errors. All
  measured Go workloads were slower than native; cold invocation was 1.27 versus
  22.57 requests/second, p95 816 versus 60 ms. The frozen report and raw evidence
  are archived as `*-compiled-118`. This motivated compiled-template caching.
- The relative permission experiment passed for the pinned standalone engine
  (`relative-permission-template-probe.json`). The implemented cache only accepts
  eligible default-permission local graphs, checks content/canonical paths and
  existing/absent config files, coalesces same-key preparations, and has a bounded
  LRU. Each worker owns a hard-link lease and distinct process/env/tmp. Reload,
  remote/npm/custom-config/ESZIP graphs bypass reuse. Real-engine race tests cover
  producer retirement, eviction, source changes preserving size/mtime, permission
  changes, cancellation, concurrency and cross-worker isolation.
- Full host races passed (`host-cache-cli-race.log`). CLI Docker probes exposed
  an incorrect initial SIGINT expectation: native returns 0 and skips draining;
  SIGTERM returns 15. Raw initial results remain in `cli-native-initial.json` and
  `cli-go-initial.json`; the latter used the old incorrect expectation of 2 and
  is NOT parity evidence. The correction and shared HTTP/worker shutdown deadline
  passed host signal tests (`host-signal-final-race.log`).
- ESZIP embedded Entrypoint::Key now takes priority over explicit entry overrides,
  matching native source and its Docker oracle. Source event entrypoint overrides,
  embedded entry priority, optional TLS default 443, beforeunload ratios including
  zero-disable, and SIGINT background cancellation have dedicated Docker probes.
- `verification-cache-cli.log` runs the full updated gate followed by a fresh
  60-sample benchmark. No result or performance advantage is assumed in advance.

- Cache/CLI functional gate passed **101/101 core, 17/17 S3, 28/28 operations,
  6/6 lifecycle, 20/20 CLI**, including Docker real-engine races. The benchmark
  is running with image `733652f7ceda9b6a7a73187f70719affee39136224092bbf421d7769e266425f`.
  No runtime code or existing function fixtures are changed during measurement.
- A separate first-invocation probe is written (`scripts/probe_cold_start.py`)
  and must execute AFTER the benchmark: three fresh containers per runtime,
  first graph preparation separated from five subsequent template-warm boots.
  It is not yet wired into verify.sh, because that script is currently running.
- Read-only native pool audit found further gaps to reproduce after measurement:
  `crates/base/src/worker/pool.rs` creates a semaphore per service path; forceCreate
  may create without a permit; per-worker reuse rotates across registered workers;
  per-request create reserves an idle worker; CLI oneshot forces parallelism 1.
  Go currently has a global cap, evicts idle workers under pressure, coalesces
  non-forced creates and returns a single worker per service. Planned Docker
  oracles: two services at max=1, forced overflow with all workers still usable,
  round-robin after forced creation, per-request reservations, and oneshot fencing.
  These source findings are NOT runtime parity evidence yet. Do not change the
  active benchmark's main fixture or run these probes concurrently with it.
- Inspector audit: upstream Deno v2.1.4 standalone explicitly disables inspector
  options. A future independent denort extension is needed; the relevant upstream
  standalone/worker/inspector source and Rust 1.82 toolchain metadata were fetched
  to `.cache/deno-*-v2.1.4.*` for inspection only. No engine fork or build exists.

- The cache/CLI benchmark completed: **60 samples, zero response errors**.
  Every Go workload remains slower than native. Median source-worker boot with
  warm caches reached 17.75 req/s versus native 22.67, up from the prior Go
  compiled-118 run's 1.27 req/s. Separate fresh-container measurements all passed:
  first source request median **Go 796 ms / native 42 ms**; subsequent fresh
  workers with warm caches **Go 54 ms / native 39 ms**. The cache does not remove
  first graph preparation. Reports are frozen as `*-cache-cli`, including
  `COMPARISON-cache-cli.md` with links to matching archived raw evidence.
- Startup probing is now wired into RUN_BENCHMARK=1 after the test harness build
  and before steady-state sampling. Environment hashes were refreshed before
  archiving; image and runtime source stayed fixed throughout all measurements.
- Six worker-pool oracle cases are now installed in `pool-main` / `pool-user`
  fixtures and `scripts/probe_pool.py`. The first diagnostic pass is running as
  `pool-before.json` / `pool-before.log` against the cache/CLI image. No pool
  implementation changes have been made yet.

- The first pool probe needed fixture corrections: synthetic Worker.fetch
  requests require `EdgeRuntime.applySupabaseTag`; oneshot forwarding requires
  separate incoming requests because native closes the associated connection
  when a worker completes. Initial invalid probes remain as `pool-before` and
  `pool-contract-before`; they are NOT acceptance evidence. Corrected baseline
  `pool-contract-baseline.json` passes all six native cases and fails all six Go
  cases, including a 200 ms initializer that makes concurrent boots overlap.
- Go pool scheduling now uses per-service permits, force overflow without a
  permit, round-robin reuse, reservation at per-request create, and a single
  oneshot permit even with forceCreate. Retirement releases the permit once;
  response completion wakes waiters. Creation failure and shutdown cancel waits.
  The old concurrent-create coalescing test was corrected to the native observed
  behavior: two available slots can prepare two distinct workers concurrently.
  Compiled TEMPLATE coalescing remains unchanged and still has isolation tests.
- Host full races passed (`host-pool-race.log`, runtime 48.834s), including
  reservation lifetime through streaming EOF and shutdown of capacity waiters.
  Docker pool checks passed **12/12** (`pool-functional.json`) with image
  `104af17605fdf202bde5faee4a25a99a8691980c179387ba0de20c44fc740eef`.
  A full regression gate is next; cached-CLI performance remains an older snapshot.
- Further source findings remain to reproduce/implement: native's default pool
  size follows available CPU (including cgroup quota) while Go defaults to 8;
  `tryCleanupIdleWorkers(timeoutMs)` uses timeoutMs as the acknowledgement wait,
  not minimum idle age. Native per-worker cleanup also checks pending async work;
  per-request strategy does not consume the cleanup channel. Go currently treats
  timeout as idle age and only checks active HTTP requests. These are still gaps.

- Full pool regression FAILED after **95/101 core cases**: Go container was
  OOM-killed (137) in `gte-small-long`, while native passed. Evidence retained as
  `functional-pool-oom.json`, `pool-oom-state.json`, `pool-oom-container.log`, and
  `verification-pool.log`. This is a real resource regression after removing the
  incorrect global eviction cap, not a completed gate. The 1 GiB / 2 CPU / 256 PID
  limits remain unchanged. A mid-suite observation already showed Go 499 MiB /
  144 PIDs versus native 209 MiB / 33 PIDs before long inference.
- Next required work is pressure-aware retirement of idle workers, with reserved,
  active and pending-background work protected, then the same gate rerun. Preserve
  the per-service / forced-overflow contracts that just passed. Do not disguise
  this failure by inflating the comparison limits or claiming pool-only checks
  prove whole-runtime compatibility. The existing Go cleanup timeout interpretation
  and async-work tracking also need correction, so resource reclamation must not
  silently discard waitUntil work.
- A CPU/quota default implementation is drafted only in
  `.cache/parallelism_linux.go.draft` (not installed or tested): affinity via Go
  NumCPU plus visible cgroup v1/v2 ancestor quotas, matching native's default pool
  sizing. Current CLI still defaults to 8. This draft is secondary to the OOM fix.

- Memory reclamation is implemented and under full validation. Go reads visible
  cgroup v1/v2 working set and ancestor limits, excluding inactive file cache.
  Above 75% it attempts to reach 60% by retiring the oldest eligible idle workers;
  user inference allocation first attempts to leave 50% headroom. These are Go
  host containment thresholds, not a claim of native isolate memory accounting.
- Retirement queries the engine's current waitUntil set over its existing private
  authenticated listener. It protects module evaluation, active HTTP, reserved
  per-request workers, the inference caller, and outstanding Go inference/S3 RPCs.
  The probe is supported by Deno.serve, node:http, and legacy serveHttp; normal
  application routes remain reachable. No new public control header is reserved.
  Native source `ext/runtime/js/async_hook.js` confirms its promise metrics track
  explicitly registered waitUntil promises, not all timers or arbitrary promises.
- Targeted races passed (`memory-pressure-initial-race.log`, 13.840s); full host
  races passed (`host-memory-pressure-race.log`, runtime 58.136s). Tests cover
  cgroup ancestor/namespace/cache calculations, internal query routing, and
  protection of background/reserved/host-I/O workers during reclamation.
- `verification-memory-pressure.log` is running the same full Docker gate with
  unchanged 1 GiB / 2 CPU / 256 PID runtime limits. The original OOM evidence and
  the pre-pool `*-cache-cli` performance snapshot remain preserved.

- Memory-pressure full Docker gate completed: **101/101 core, 17/17 S3,
  28/28 operations, 6/6 lifecycle, 20/20 CLI, 12/12 pool**, with real-engine
  races. Image `2a6a8e7d8ad34401d9043d3aef10da3d2b6904189ed10b81cb9ef7ff85ede2a3`
  remained running without OOM at the original resource limits. Archived raw
  evidence uses `*-memory-pressure`; container state/logs use
  `memory-pressure-state.json` and `memory-pressure-container.log`.
  `COMPARISON-memory-pressure.md` explicitly retains the earlier cache/CLI
  benchmark and links its immutable files. This is containment evidence, not
  complete native resource accounting or a new performance measurement.
- Cleanup API oracle fixtures are now probing acknowledgement timeout, pending
  waitUntil, per-request reservation, and zero-deadline asynchronous cleanup
  against both images before implementation changes.

- Corrected cleanup baseline (`cleanup-baseline.json`) passes native 4/4 and Go
  1/4: idle age, pending waitUntil and per-request reservation are real gaps.
  The initial `cleanup-before` cases used positive timeout for background and
  reservation and missed two errors; retained as narrower historical evidence.
- Cleanup now sends independent per-worker idle queries and counts ACKs within
  the requested deadline. Zero timeout or caller cancellation does not retract
  a dispatched request. It protects waitUntil/active/host work and is disabled
  for per-request/oneshot policies, matching native's cleanup consumer. Close
  cancels and joins pending queries; HTTP admission is locked against retirement.
  Targeted races passed (`cleanup-initial-race.log`, 10.435s); full host races
  passed (`host-cleanup-quota-race.log`, runtime 61.087s).
- Default parallelism now combines affinity with visible cgroup CPU quota and
  ancestor constraints. The initial draft incorrectly rounded UP. Upstream Rust
  `available_parallelism` floors quotas and clamps to one; Docker confirms 1.5
  CPU => one reserved slot (`pool-default-fraction-native.json`) and 2 CPU =>
  two (`pool-default-quota-native.json`). V1/v2, fractions and missing limits
  have unit coverage. Initial invalid `pool-default-baseline` / diagnostics
  remain; default-capacity forwarding now uses separate incoming requests.
  Source: https://raw.githubusercontent.com/rust-lang/rust/1.90.0/library/std/src/sys/pal/unix/thread.rs
- The full gate now records `verification.json`: stage completion and exact
  artifact hashes, source snapshot consistency, and a failure report replacing
  potentially stale aggregate counts. Cleanup and default-quota Docker checks
  are included. This next gate and benchmark must finish before claiming the
  cleanup/quota build passed Docker or reporting its performance.

- The initial cleanup/quota full gate FAILED **99/101 core cases**, before S3,
  later Docker checks or any benchmark ran. `worker-reuse-force-load` exposed
  reuse racing an in-flight zero-timeout cleanup query; final AI session cleanup
  exposed a legacy top-level accept loop incorrectly protected by moduleLoaded.
  Evidence: `functional-cleanup-initial.json`, `verification-cleanup-initial.json`,
  `environment-cleanup-initial.json`, `cleanup-initial-state.json`, and
  `verification-cleanup-quota.log`. The manifest correctly replaced the aggregate
  report with a failure notice instead of counting stale later-stage artifacts.
- The fix fences non-forced service reuse during a pending idle query. A positive
  decision retires the worker; a negative decision wakes creates to reuse the
  same state, preserving waitUntil. Queries still continue after zero deadlines.
  Serving modules with top-level await are eligible if waitUntil is empty;
  native's per-worker early-drop path explicitly handles module evaluation.
  This corrects the previous blanket module-evaluation protection statement.
  Tests now fence the actual query and prove both replacement and reuse; Deno
  serve().finished and top-level legacy accept loops are covered. Docker cleanup
  also tests immediate post-cleanup create and a legacy top-level await worker.

- Cleanup ordering regression tests passed (13.380s); the expanded Docker cleanup
  suite passed **10/10** (`cleanup-ordering-docker.json`). It includes immediate
  create after zero-deadline cleanup and cleanup of a legacy top-level accept loop.
- Quota testing exposed a separate intermittent NATIVE scheduler defect:
  `pool-partial-release-diagnostic.json` shows native's blocked create timing out
  after just one of two reservations was released; Go completed it. Native
  `ActiveWorkerRegistry::mark_idle` does not update its HashSet cursor. With no
  cursor, create can inspect the still-reserved first hash entry, miss the idle
  entry, and wait again without another notification. Earlier `default-quota`
  failures were this behavior; calling them all invalid fixtures was too broad.
  The capacity oracle now releases ALL reservations before awaiting creation,
  so it measures default capacity separately from this scheduler limitation.
  The partial-release case is retained as diagnostic evidence, not counted as
  a positive pass or erased by a retry. Go currently scans for any idle worker;
  exact reproduction of this native scheduling defect remains a difference.

- The corrected full gate has passed **101/101 core, 17/17 S3, 28/28 operations,
  6/6 lifecycle, 20/20 CLI, 16/16 pool, 10/10 cleanup**, including Docker races.
  Fresh-start probing and the 60-sample benchmark are now running in
  `verification-cleanup-ordering.log`; source inputs remain frozen. No concurrent
  builds or container probes are allowed during measurement.
- Before measurement began, native inspector prototypes passed all three modes:
  inspect, inspect-wait, inspect-brk (`inspector-native-prototype.json`). They
  verified an initially empty user target list, target appearance on invocation,
  CDP evaluate, and the initial pause/resume for inspect-brk. This is native-only
  oracle evidence; Go still rejects inspector options. Deno 2.1.4 node:inspector
  open/url are TODO stubs; calling open returned null URL. A JS wrapper alone
  therefore cannot enable the missing external inspector server.
- A source-only Deno 2.1.4 archive was fetched to `.cache/deno-source` for an
  independent denort extension investigation (SHA256 of upstream tarball:
  `218346a11671b858ec4c5e6202d489ce66ea11bcf131af2f803f3bf37d97330a`).
  No custom engine has been built or installed; the benchmark uses the same
  pinned unmodified Deno/denort as before. Source and patch preparation alone
  do not establish inspector support.
- Also before measurement, an interrupt during active SIGTERM drain was reproduced
  (`signal-interrupt-before.json`): native exits 15; Go exits 2, both promptly.
  A signal-loop/main-shutdown draft under `.cache/after-benchmark-signals` keeps
  the first exit status, listens throughout manager drain, and uses SIGINT to
  cancel a separate force context. It has NOT been installed or tested, so this
  remains an open CLI gap. Do not edit the benchmark's runtime source to apply it
  until measurements and their source manifest have completed.

- Cleanup/order/quota/memory snapshot completed its full gate and benchmark:
  **60/60 samples, zero response errors**, plus six fresh-container startup
  samples. Image `a85a359289216260c62c5bb1297a99816a6e898fa88a5fc69851c450fdf14f6d`
  is also tagged `go-edge-runtime:cleanup-ordering`. Immutable reports use
  `*-cleanup-ordering`; `source-cleanup-ordering.tar.gz` includes the exact
  tested source and hash manifest, with its checksum in `archive-cleanup-ordering.json`.
  Source files were unchanged throughout measurement, confirmed by the gate.
- All ten workload/concurrency combinations remain slower in Go. Median ratios:
  hello c16 0.330, cold-with-warm-caches 0.807, embedding c1 0.963, S3 c8 0.228.
  Fresh-source first invocation medians: Go 815 ms / native 41 ms; later new
  workers with warm caches: Go 52 ms / native 40 ms. These are local samples,
  not capacity/SLO or full compatibility evidence.
- Only after this archive completed, the SIGTERM-drain/SIGINT fix was installed
  from the reviewed draft. It now needs actual signal tests and Docker validation.
  Independent denort toolchain preparation is starting separately; no custom
  engine is yet part of the Go runtime or its archived measurements.

- SIGTERM drain interrupted by SIGINT now passes both real subprocess/race and
  Docker checks, preserving the first exit status 15 and promptly ending pending
  background work. `cli-signal-drain.json` records **22/22** CLI checks for image
  `071e98b0ed39af56dcb5a124ec72916faa9fde850a2fd7a3f3089d2cb1d0ad12`.
- Native logging probes corrected an initial test assumption: main/event
  `console` bypasses host logging, including quiet mode and console.debug.
  User logs go exclusively to the event sink when configured; otherwise the
  pinned non-tracing native build logs all console levels at host error level.
  Log event messages include their terminating newline. The initial oracle
  (`logging-before.json`) is invalid for acceptance; the corrected baseline
  (`logging-contract-baseline.json`) passed native 8/8 and Go 0/8.
- Go now parses the five global logging options before/after subcommands and
  separates host filtering from main/event console output and user event routing.
  `logging-routing.json` passed **16/16**, and real-engine `go test -race ./...`
  passed (`logging-host-race.log`, runtime package 69.226s). Image:
  `8e500ffd9334cb99d9bd14c0564761e4fefd351c95892bc0ab13b56f61d80430`.
  Exact host formatting, RUST_LOG filters and exhaustive argument diagnostics
  are not covered. The logging suite is now part of verify.sh; this newer image
  has not been benchmarked. Archived cleanup-ordering measurements remain intact.
- An independent patched Deno 2.1.4 denort build is running in a dedicated,
  resource-limited Docker container (`denort-build.log`). This remains an engine
  prototype; Go inspector flags are still explicitly unsupported until actual
  debugger behavior, loader isolation and lifecycle regressions are verified.

- Logging lifecycle recheck passed **6/6** (`lifecycle-logging.json`). The first
  CLI rerun was **21/22** (`cli-logging.json`): native memory-ratio-0 unexpectedly
  retired at the CPU soft limit. Source inspection found an invalid fixture
  assumption: soft=0/hard=1000 DOES NOT disable native CPU supervision. The
  notification fixture now uses both limits zero for wall/memory tests and equal
  positive limits for CPU tests. The rerun passed **22/22** in
  `cli-notification-isolated.json`. The original failure remains recorded.
- Main worker loss previously returned Go exit status 0. Native returns 1 for
  unhandled throws, promise rejection and scheduleTermination. Its main Deno
  namespace also has no public Deno.exit; calling it throws TypeError. The first
  exit probe (`main-exit-before.json`) used incorrect assumed exit codes for the
  API/termination cases; raw logs show the actual behavior and are retained.
  The corrected fixture checks API presence as well as all five exit paths.
  Go now removes the main/event exit API and reports main loss as failure,
  closing public serving immediately. Real subprocess races passed 3.818s and
  Docker passed **10/10** (`main-exit-corrected.json`, image
  `2cc65595631b4f4a2e44c743947b3b2cd2726035c7b0560d2f3500368337d934`).
- Mixed zero CPU thresholds received a separate native/Go oracle across all
  three policies (`cpu-zero-before.json`): native **12/12**, Go **8/12**.
  Both-zero disables supervision. Soft-zero/hard-positive retires per-worker
  instances; hard-zero/soft-positive terminates workers under every policy.
  Go previously disabled each zero threshold separately. The supervisor fix
  retains mixed zero thresholds and checks hard termination before soft retire;
  real-engine and Docker validation is now running. All newer results remain
  separate from the archived cleanup-ordering performance snapshot.

- CPU zero-limit liveness checks first passed 24/24 (`cpu-zero-corrected.json`),
  but those assertions did not yet compare the failed fetch's error class.
  Native distinguishes a retired registry entry (`WorkerAlreadyRetired`) from
  a destroyed/missing entry (`InvalidWorkerResponse: user worker not available`).
  Go now makes the same distinction and uses the native retired-worker message.
  The stricter CPU suite compares complete JSON responses, including phase,
  name and message. The hard-limit event test also now uses equal positive
  soft/hard values, removing its unrelated zero-soft retirement race.
- Full Docker gate passed for image
  `a3979504d57aac26002049a7e4ceb56a24b553215447ad0563c699751d98175a`:
  **101/101 core, 17/17 S3, 28/28 operations, 6/6 lifecycle, 22/22 CLI,
  16/16 logging, 10/10 main-exit, 24/24 CPU-zero, 16/16 pool, 10/10 cleanup**,
  plus real-engine race tests. `verification-logging-exit-cpu.log` and its
  manifest record the run. This gate did not run a new benchmark; its aggregate
  report explicitly identifies the older cleanup-ordering performance image.
- Independent Deno 2.1.4 denort compiled in 23m54s, SHA256
  `efe86710dc9c43a5774a94579e868e75f94374c63439d4b1a95c971ebf104ee4`.
  Exact source/patch/toolchain identities are in `denort-build-environment.json`.
  The first test accidentally selected the stock compiler cache; the second
  could not execute on the host's older libc. Both are preserved as diagnostic
  failures. The custom engine requires GLIBC >=2.35 and runs in the tested
  Debian bookworm Docker image (GLIBC 2.36).
- Real Docker custom-engine probes passed inspect, inspect-wait and inspect-brk
  on a standalone app and on the actual Go bootstrap. The latter first breaks
  in bootstrap's onnx.js, not user code. A separate CDP prototype sets a pending
  breakpoint at the included user URL, resumes the bootstrap pause, and stops
  at hello/index.ts line zero after EdgeRuntime.waitUntil is installed. It can
  retrieve user source, evaluate, resume and serve the request. This mechanism
  still needs a Go CDP relay, lifetime handling and isolation regressions.
  Evidence: `denort-inspector-prototype.json`, `denort-inspector-bootstrap.json`,
  and `denort-inspector-user-entry.json`. A failed bootstrap probe omitted the
  private HTTP token and correctly received 401; it is preserved separately.
- Native --inspect-main probes passed all three user modes. Main is always an
  ordinary inspector target and never waits or breaks; event workers are not
  targets. `inspector-main-native-prototype.json` records the observed behavior.
  No custom Deno engine has been installed into the Go runtime image yet.

## Packaged independent inspector implementation

- The independent Deno engine patch, build and package scripts now live under
  `engine/` and `scripts/build_engine.sh`. A fresh extraction of the pinned source
  was built with the canonical script; the cached build took 6m36s. Package image
  `b93c63623f3ce672edb5426351dd6670bd16eddb61c47ba8403c246e694dc1ff`
  includes standalone inspector v2 and the main CLI port-zero fix. The package
  manifest records source, patch, toolchain, binaries and archive hashes. This
  custom non-LTO engine's performance has not yet been measured.
- Go now owns inspector discovery and CDP sessions. The startup handshake gives
  the exact relocated bootstrap URL, avoiding the original suffix-matching bug
  reproduced by real-engine tests under a shared temporary directory. The relay
  maps request IDs, suppresses private bootstrap pauses, pauses on the first
  application dependency and preserves later user breakpoints. Source retrieval,
  lexical evaluation and reconnect are included in the Docker probes.
- Inspected wait/brk workers are returned by create before a debugger connects;
  HTTP readiness is separate. Real-engine race tests passed in 8.417s, including
  shutdown while unattached or paused and requests waiting during startup.
  Earlier failures and corrected create-before-session comparisons are retained
  as `inspector-engine-race.log` and `inspector-create-corrected.json`.
- Packaged runtime image
  `c4914aa9131a6da645caceb5f8de0feb1ceb942c2c4da980b67275ea988ea685`
  passed **12/12** paired Docker inspector cases (three modes, main on/off, both
  runtimes): `inspector-packaged-functional.json`. Its focused real-engine race
  results are `inspector-packaged-race.log`. This is not yet a complete regression
  gate or a benchmark of this image.
- Native idle main inspectors stalled at Runtime.enable in all three modes.
  Adding periodic health requests made main CDP sessions work. Both diagnostics
  remain in `inspector-native-expanded-diagnostic.json` and
  `inspector-native-main-wake.json`; the formal main inspector probe explicitly
  includes HTTP activity. Full idle scheduling equivalence is not claimed.
- Generated Rust compilation outputs were removed after packaging to recover
  about 3.4 GiB for full Docker validation. Source archives, patched source, Cargo
  downloads, final engines and exact build evidence remain. No unrelated cache,
  container or repository was removed. Full native parity remains unfinished.

- Complete packaged-inspector Docker gate passed for image
  `0902cafa50987bf2d9942045a921ed5d79a97dd7566c67f7cb3bec8d2c33f27c`:
  **101/101 core, 17/17 S3, 28/28 operations, 6/6 lifecycle, 22/22 CLI,
  16/16 logging, 10/10 main-exit, 24/24 CPU-zero, 12/12 inspector,
  16/16 pool, 10/10 cleanup**, plus full real-engine race tests (runtime100.493s).
  The private S3 helper inspector test also passes in the full gate.
- The new engine's benchmark completed **60/60 samples, zero response errors**,
  three rounds per runtime/workload. Go/native median RPS ratios: hello1 0.642,
  hello16 0.329, JSON16 0.383, crypto16 0.362, binary8 0.623, warm-cache
  worker boot1 0.768, embeddings1/4 0.978/0.918, S3 1/8 0.311/0.227.
  Go is slower in every tested workload. First-source invocation medians across
  three fresh containers: native40.853ms, Go1080.638ms; warm-cache new workers:
  native41.597ms, Go53.118ms. These are local samples, not capacity/SLO proof.
  Exact identities and raw evidence are archived with the `-inspector` suffix.
  No other task build/test/probe ran during the measurements. Existing unrelated
  host containers remain a recorded environmental limitation.
- Full native parity is still not achieved: OpenTelemetry, remaining CLI
  behavior, broader lifecycle/resource semantics and module/filesystem edge cases
  remain. Source-only audits and unexecuted next probes are staged under `.cache`
  for follow-up work after this immutable snapshot; they do not count as passes.

## Additional CLI contracts after the inspector snapshot

- Image `d2373f80b8f8290291945b4983894d91e8bf05a10c832e3233863e0135845b01`
  passed **52/52** additional paired Docker checks, recorded in
  `cli-extra-functional.json`. The suite now participates in `scripts/verify.sh`.
  It covers public TCP_NODELAY flag syntax, merged global/user static patterns,
  periodic rate cleanup configuration, optional exit timeout values, deprecated
  decorator values, and local/remote bundle timeout boundaries. Go parser
  rejection exit codes still differ from native; acceptance alone is counted.
- Socket tests read TCP_NODELAY from actual plain/TLS-wrapped sockets. Rate
  tests verify idle expiration without new traffic and joining the sweep loop.
  Full real-engine race tests passed on the preceding CLI image `9bad05c6…`
  (`cli-extra-engine-race.log`); after the local-only zero-timeout change,
  focused real-Deno bundle tests passed (`cli-bundle-local-race.log`), including
  an HTTP server assertion that zero-timeout local-only resolution never fetches.
- The pinned native image both succeeded and timed out for identical local
  zero-timeout bundle inputs. `cli-extra-timeout-before.json` and
  `cli-extra-timeout-local-only.json` preserve both outcomes and the earlier
  incorrect test assumptions. Go allows local-only compilation for zero;
  cached remote/npm/workspace behavior is not claimed equivalent. Initial static
  fixture failures are retained: native blocklists synchronous readTextFileSync,
  whereas the corrected asynchronous asset reads work in both runtimes.
- No new complete gate or benchmark has run for these CLI changes. The immutable
  `COMPARISON-inspector.md` and source archive describe the earlier inspector
  image, not the current CLI source or image.
- Native OpenTelemetry baseline and flush probes are recorded separately in
  `otel-native-baseline.json` and `otel-native-flush-baseline.json`. They verify
  tracing/metrics global providers, asynchronous context, W3C parent IDs,
  custom spans/counters/histograms and Replace console export. Native Capture
  fails with a core.wrapConsole TypeError. These are native baseline observations;
  Go still rejects otelConfig and does not yet pass telemetry parity tests.

## Go-owned application OpenTelemetry

- A Go exporter now handles HTTP JSON/Protobuf, batches, resource/header
  configuration, retries and metric aggregation. The independently executed
  Deno API facade preserves native tracer/meter/context behavior, W3C propagation,
  dropped span-event semantics and console export. Adapted Deno/OpenTelemetry
  licenses are included in the source and Docker image. No Supabase Rust backend
  is invoked. Complete native telemetry parity remains unfinished.
- Focused real-engine race tests passed in 5.921s: six concurrent trace contexts,
  background span/log flush during shutdown, observable and batch callbacks,
  callback removal, and sealed private initializers/host credential isolation.
  Full real-engine regression then passed (runtime 113.728s) for source matching
  runtime image `f0cf359c2de6574fbe0723f050d639128697b00a341e50d6f84a14bd0e0f7d7a`.
  Logs are `otel-engine-race.log` and `otel-full-engine-race.log`.
- The first 34-case paired collector run passed 31/34. All three failures were
  the harness assuming the application protocol controlled native's separate
  host exporter: native sends V8-internal spans as JSON even when application
  spans/metrics/logs use Protobuf. The original data is preserved in
  `telemetry-before-host-protocol.json`; the corrected harness passed **34/34**
  on image `f0cf359c2de6574fbe0723f050d639128697b00a341e50d6f84a14bd0e0f7d7a`.
  Native host span coverage remains explicitly outside application parity counts.
- Capture works in Go, while the native baseline crashes. This follows the
  recommended fix-and-document assumption after no optional preference response;
  it is not user-confirmed bug-for-bug parity and is not included in the positive
  equivalence count. SDK attributes identify Go honestly. Native engine-internal
  measurements, full instrument/exporter options and networking/context boundary
  cases remain listed in `docs/TELEMETRY.md`.

- The complete Docker gate started 2026-09-14T14:31:28Z and passed for image
  `75b3b8dd5dd3235d156e0b2844f05146ea3fcbd7d42c021fcc036db832fd53e5`:
  **101/101 core, 17/17 S3, 28/28 operations, 6/6 lifecycle, 22/22 CLI,
  52/52 additional CLI, 16/16 logging, 10/10 main-exit, 24/24 CPU-zero,
  12/12 inspector, 34/34 application telemetry, 16/16 pool, 10/10 cleanup**,
  plus full real-engine races (runtime111.585s). The gate's successful completion
  does not mean a zero-error benchmark: all failures remain in performance data.
- **60/60 performance samples completed, with 1 Go response error**: S3,
  concurrency1, round3 returned `WorkerAlreadyRetired`. Median Go/native RPS
  ratios are hello1 0.637, hello16 0.331, JSON16 0.430, crypto16 0.367,
  binary8 0.617, warm-cache worker creation1 0.664, embeddings1/4 0.963/0.934,
  S3 1/8 0.260/0.220. Go is slower in every measured workload. First-source
  invocation medians: native40.365ms/Go1123.103ms; warm-cache new workers:
  native39.750ms/Go61.175ms. No task build/test/probe ran during measurement.
  Results remain local samples on a shared host, not production capacity/SLO proof.
- This snapshot is archived with suffix `telemetry-cli` before subsequent fixes.
  The S3 retirement error needs diagnosis and reproduction. It must not be
  dropped from this comparison or described as a zero-error run. Remaining full
  parity work and fresh source audits are staged in `.cache/next-after-telemetry-gate.md`.

## Idle memory retirement repair and focused S3 benchmark

The telemetry/CLI full benchmark retained one Go `WorkerAlreadyRetired` error.
Real-engine race regressions reproduced pool reuse during a memory-pressure idle
query and stale idle replies retiring a worker after a new request had completed
with pending background work. Memory reclamation and explicit cleanup now share
an exclusive idle-query fence; request admission invalidates the earlier idle
snapshot, and cancellation releases the fence. Existing per-worker handles can
still become invalid after explicit cleanup or resource retirement, as in native.

The corrected complete Docker race suite passed (runtime 115.073s), S3 passed
17/17 and cleanup passed 10/10. The first full test command mounted source read-only
and failed two fixture-directory creations; `memory-retirement-read-only-harness.log`
is preserved alongside the successful complete writable-image rerun.

The focused S3 benchmark completed 12/12 alternating 30-second samples with zero
Go/native errors. Median native/Go RPS: concurrency 1, 294.75/90.99 (0.309x);
concurrency 8, 639.45/139.59 (0.218x). This run logged zero memory-pressure
retirements; the deterministic tests, not this benchmark alone, exercise that
race. It is not a paired improvement estimate over the older mixed-workload run.
Go is still slower. Source/image/results are frozen in
`reports/archive-memory-retirement.json`, `reports/source-memory-retirement.tar.gz`
and `reports/COMPARISON-memory-retirement.md`; source archive SHA-256 is
`2426221da4523f40431207caa263014985eb346f56defce23acc708ee80d50c0`.
The image is `sha256:5bc206de3ec50ea08a09062c3db4c9b1c888f754dad74da949318df5589af2d9`.
Later waitUntil changes must not be attributed to these performance measurements.

## waitUntil promise hook implementation

The native/Go Docker baseline exposed thenable getter, Promise constructor/species
and unhandled-rejection differences. Native also retains settled, duplicate and
proxy promises after their work is done; those four defects are fixed under the
previously stated working assumption and recorded separately. The user has not
replied to the optional native-defect preference question.

The independent Deno engine now uses its composable promise resolution hook,
a private Set and drain notifications. No user-promise `.then`/constructor/species
observation occurs, non-promises keep their identity, and unhandled rejection is
no longer silently handled by the bootstrap. The focused real-engine race suite
passed in 9.094s, including shutdown side effects, reinitialization rejection,
concurrent telemetry context and private builtin overrides. A first test used an
original physical module URL that the immutable loader correctly denied; the
corrected test uses the compiled relative module path. Both logs are retained.

Docker image `sha256:ac52779966e86aa81acece24f33cc04b82d47b7ac2f454d99f65f9ff01448d82`
passed 26/26 equivalent cases and separately verified 8 observations of the four
native retention defects. Files: `wait-until-functional.json`,
`wait-until-differences.json`, `wait-until-after.log`. The probe is now in the
complete gate. No new performance measurement applies to this image yet.

## Complete waitUntil gate passed

After the local MinIO disk-threshold failure and removal of this project's
regenerable host Go caches, the complete gate started at 2026-09-14T15:28:30Z
passed. Real-engine races: runtime 120.729s, S3 1.583s, telemetry 1.210s.
Counts: core 101/101, S3 17/17, operations 28/28, lifecycle 6/6, CLI 22/22,
additional CLI 52/52, logging 16/16, main-exit 10/10, CPU-zero 24/24,
Inspector 12/12, application telemetry 34/34, pool 16/16, cleanup 10/10,
waitUntil 26/26. Eight observations of four native waitUntil retention defects
remain separate from the equivalent-case count. This gate ran no benchmark.

Actual Go image:
`sha256:53e4e4e889b7b2b292e7f81a3127838bbe5760b925726c490df5971e717739ad`.
Its RootFS layer IDs are identical to the focused `ac527799...` image; image
configuration identity changed. The current gate's actual image is recorded in
its environment and archive manifest. Failed disk-threshold evidence is preserved
as `verification-wait-until-minio-full.*` and `s3-wait-until-minio-full.json`;
`cache-cleanup-minio-threshold.json` records only project-cache cleanup.

New isolated diagnostics identify further unfinished scope: public WorkerOptions
serialization (unknown fields, toJSON, BigInt and tuples), large valid wall
budgets overflowing Go UnixNano deadlines, and cleartext HTTP/2 plus TLS ALPN
behavior. Source/results are in `worker-options*-baseline.json` and
`http2*-baseline.json`. Native max-u64 CPU budgets also overflow its i64 comparison
and terminate immediately; that native defect must not be mislabeled as a
successful large-budget equivalence case. No fixes for these follow-ups are
included in this verified snapshot.

## Worker options, retirement and S3 memory follow-up

The public scalar WorkerOptions conversion and large time.Time deadlines now
have 56 equivalent Docker observations; max-u64 native CPU overflow remains a
separate defect. See WORKER_OPTIONS.md. Docker builds now use a named compiler
cache mount; exact old project build-cache IDs were removed with archived image
tags verified unchanged. No unrelated caches or containers were pruned.

Soft retirement now fences new requests and asynchronously waits for pending
promises, while CPU/wall/memory monitoring continues. Hard limits terminate the
engine directly. A blocked early-drop handler also remains subject to the hard
budget. The first exit implementation incorrectly referenced an unavailable
op_exit, and an event-only probe falsely passed; the complete gate caught its
unhandled exception. Clean exit assertions and a working Deno.exit adapter now
cover that regression. WAIT_UNTIL.md records the invalid evidence and correction.

The first complete gate started 2026-09-14T16:05:12Z. Go races passed (runtime
131.496s), core passed 101/101, but S3 passed only 16/17: the 50 MiB multipart
case hit Memory. Failure artifacts and actual image IDs are retained under
verification-worker-limits-first-failure*. Subsequent resource and allocation
fixes are described in S3_MEMORY.md, including failed intermediate attempts.
The final focused large-read probe retained both Go workers, and the corrected
soft-retirement probe passed eight bounded checks. Queued warning events while
JavaScript is blocked remain an engine-level difference.

The second complete gate (2026-09-14T16:28:39Z) passed races (runtime 137.770s),
core 101/101, S3 17/17, S3 worker retention 2/2, operations 28/28 and lifecycle
6/6, but failed the CLI memory-warning ratio 10 case. It had waited for RSS 80%
before querying a much lower warning threshold. Query admission now considers
the lower configured warning ratio. The new regression failed before the fix
(2.844s); focused races passed afterward (18.402s), and all 22 CLI comparisons
passed. Second-attempt artifacts are preserved as *-worker-limits-second-failure.*.

The third complete gate passed from 2026-09-14T16:40:28Z to 16:56:53Z with the
corrected warning trigger and stronger S3 memory/retention, WorkerOptions and
soft-retirement stages. Runtime races took 140.684s; S3 1.412s and telemetry
1.169s. Core 101/101, S3 17/17, two-runtime large-read retention 2/2, scalar
WorkerOptions 56/56 and bounded soft-retirement checks 8/8 passed alongside all
previous stages. Native-defect observations remain separately reported.

Actual image: sha256:5c585ecb3ba4a80c8f8b563f33ec449a83b4afabf665a6377810ee6af904c0eb.
This gate ran no new benchmark. Source, images, reports and hashes are archived
under the worker-limits suffix. Exact resource accounting and the remaining
native contracts are unfinished. Networking prototypes and diagnostics remain
outside this frozen source snapshot.


## Public HTTP/2, TLS and connection-drain follow-up

The Go listener now handles clear and TLS prior-knowledge HTTP/2, preserves
native no-ALPN behavior and the native http:// function URL over TLS, and exposes
the 0..95 keepalive exit extension. Go tracks accepted sockets across HTTP/1,
HTTP/2 and WebSocket. Pending TLS handshakes close separately; accepted sockets
without a first request stay until the shared deadline. Go's default five-second
StateNew shutdown heuristic was replaced by explicit drain behavior. The initial
HTTP/2 registration callback handles a race with beginning GOAWAY notification.

Native source and Docker baselines are recorded in NETWORKING.md. Staged race
checks passed before integration. Formal CLI-package races passed in 11.039s.
Image sha256:8a77b943dd5c142a82db389f2a58a41338b342766c895e313c16f9558181f74c
passed 24/24 initial network scenario observations; the protocol scenario itself
includes 12 requests through main/user functions per runtime. Two further
no-connection/ratio-95 observations also passed. The full verification script now
runs all 26 network scenarios. Artifacts: network-transport-focused.*, and
network-no-connections.*. This is bounded network coverage, not full frame,
TLS-cipher, buffer or timeout equivalence.

The complete networking gate passed from 2026-09-14T17:01:58Z to 17:32:08Z.
All prior functional stages and 26/26 networking observations passed; runtime
races took 143.683s, S3 1.432s, telemetry 1.182s and CLI 12.756s. The fresh
benchmark completed 60 samples (three rounds, 10 seconds each), with zero native
and zero Go response errors. Both steady-state CPU/wall limits were disabled;
worker memory was 150 MiB, and containers each had 2 CPU / 1 GiB / 256 PID limits.

Actual measured Go image:
sha256:b2a269d3ad09224277c0309683191d6078cb7fb6599ec76cbe7078dfa81e99a5.
Median Go/native RPS ratios: hello c1 0.634, hello c16 0.334, JSON c16 0.435,
crypto c16 0.363, binary c8 0.617, cold c1 0.681, embedding c1 0.954 / c4 0.925,
S3 c1 0.440 / c8 0.464. First source-backed user request medians were native
45.842 ms and Go 1141.116 ms; warm-cache new workers 40.741 ms and 63.529 ms.
These are local short-run measurements, not production capacity or proof of
full native parity. S3 correctness passed under this workload but does not prove
all provider/resource-pressure semantics.

Source, artifacts and image identities are archived under the network suffix.
The separate unbundle/stdout prototype is outside this measured snapshot and
will be adopted only after archival.


## 2026-09-14: Public ESZIP extraction and binary stdout adoption

Adopted the isolated CLI extraction implementation after archiving the completed network gate. Staging Docker evidence: 42/42 extraction cases and 4/4 binary stdout cases, image `2418535270a859daa1bb6843eb9bfcec78647d328aafa5d6cb14ec8d9dee0763`; the complete ESZIP package passed race tests. Both commands now have dedicated stages in the canonical verification gate. The stdout probe uses the invoking UID/GID for portable file inspection. The canonical gate is pending; staging evidence does not replace it. Native path escapes are rejected and complete BYONM runtime/legacy VFS execution remains open. See [UNBUNDLE.md](UNBUNDLE.md).

The canonical gate passed from `2026-09-14T17:37:43Z` to `2026-09-14T17:57:26Z`, Go image `f63312b5cf385ee88a44aeceee205636f04e3100ab56317323dc41fc9347e8a0`. All 42 extraction and 4 stdout observations passed, along with every existing stage. Race tests: CLI 12.054s, engine 3.136s, ESZIP 2.029s, inference 1.626s, runtime 140.651s, S3 1.405s, telemetry 1.172s. No performance rerun was performed for this CLI-only snapshot; the immutable network report remains the latest measured performance. BYONM runtime work is still isolated in staging and excluded from this snapshot.


## BYONM runtime and producer integration

Integrated the independently tested BYONM loader and Deno-compiler-to-ESZIP converter after archiving the complete unbundle gate. Go owns VFS extraction, import-map/scoped workspace restoration, package-directory authorization and archive encoding. The standalone compiler executable is never executed. Native Supabase remains a comparator only.

Final staged image `0d1ed5f1100b085b36d56464f9f4c653b8d02e7c9ac3cd02b045b1b52e4b7226` passed 14 network-none packaging, 60 source-absent/network-none main/user execution and 26 public extraction checks. Real-Deno ESZIP race tests passed in 3.673s. A remote archive containing an HTTP redirect, TypeScript and JSON is tested after its download server closes. Static resources are user-only in the tested native archive; main returns NotFound. User source and host files remain hidden.

Preserved failures include unsupported vfs loading, lost scoped import maps, CommonJS package-resource denial, one-second probe cancellation, and two rkyv subtree-order defects (workspace/static vector and long symlink target vector). Native rkyv 0.7.44 diagnostics located both encoding defects; subsequent native consumption passed. The verification manifest now hashes symlink targets, and source archival must retain those links. The complete canonical gate is pending. No new performance measurement is claimed. Full workspace/versioned resolver, managed peer-context, legacy migration and engine-resource contracts remain unfinished. See [BYONM.md](BYONM.md).


The canonical BYONM gate passed from `2026-09-14T18:22:43Z` to `2026-09-14T18:43:31Z`, Go image `78814be9cc98c6dcdd753b627bcc9f72db11b2aedebbbaa0d989d5a251d9ddf3`. All 14 packaging, 60 source-absent offline execution and 26 extraction observations passed; all existing stages also passed. Race tests: CLI 12.134s, engine 3.567s, ESZIP 5.548s, inference 1.543s, runtime 139.746s, S3 1.399s, telemetry 1.169s. The immutable `COMPARISON-byonm.md` and `archive-byonm.json` retain the source/image/artifact identities. The network snapshot remains the latest measured performance. Resource-meter work is isolated in `.cache/resources-prototype` and is excluded from this snapshot.

## Independent resource engine v2

The canonical tree now includes the v2 private Deno/V8 meter, ArrayBuffer budget,
Go boot handshake and per-entry CPU timers. Staging passed 7 engine probes,
34 equivalent resource observations, 10 separate native-defect observations and
all package race tests. Exact source/images and failed-then-fixed test evidence
are in `reports/resource-v2-stage-manifest.json`. The canonical gate passed 2026-09-14 19:46:06–20:09:43 UTC: all prior stages plus
34 resource contracts and 10 separate native-defect observations. It did not
run a benchmark. Frozen evidence is in `reports/archive-resources-v2.json` and
`reports/COMPARISON-resources-v2.md`; latest measured performance remains the
network snapshot. See [RESOURCES.md](RESOURCES.md).

## Resource events and native task dispatch v3

Adopted only after 12 engine probes, 40 resource contracts, 10 pre-listener cases,
10 separate native-defect observations and complete package/race tests passed.
`reports/resource-v3-stage-manifest.json` fixes the staging source and images.
Private native tasks replace user bootstrap signal polls/statistics timers;
resolved modules stay available and stalled top-level await errors are restored.
Shutdown includes complete mem-check capture fields and final CPU; asynchronous
exceptions now report measured CPU. See [RESOURCES.md](RESOURCES.md). Canonical
full gate and new three-round benchmark are next. No staged throughput claim.


## 2026-09-15: Options v2 verification and explicit defect policy

The expanded canonical gate passed from 2026-09-14 21:44:36 to 22:22:18 UTC,
image `3bc9544f648ab3e68c7735423ec458a4204d44fb35b763291549c965e8d6fc77`.
All 36 stages completed, including all-package race tests, nested options, core
namespace isolation, public descriptors, S3 conversion/retry, context conversion
and long rate windows. Sixty performance samples had no response errors; Go
throughput ranged from 0.33 to 0.95 times native. First source invocation medians
were native 41.68 ms and Go 1131.30 ms; warm new-worker medians 39.71/62.41 ms.
The legacy connection fix is staged separately and excluded from this image.

The user explicitly approved fixing confirmed native defects and documenting
compatibility differences. This supersedes older entries describing an unanswered
optional preference; immutable evidence and historical text remain unchanged.
Full functional parity remains unfinished.


## Legacy connection adoption and private host transport

Adopted legacy socket facades after archiving options v2. The combined Docker
probe passed 12 paired observations and one separate raw-I/O hardening check.
A further Request.signal baseline exposed Go's private authentication request.
The fourth private transport prototype passed 12 paired observations, ten
pre-listener checks and the real-engine race test (1.120s). Earlier startup,
module sealing and notification/TLA failures remain archived. The final tree
retains eager configured-S3 startup and adds constructor symbol hooks. The
complete gate and new performance measurement will describe that exact tree.
See LEGACY_NETWORK.md and PRIVATE_TRANSPORT.md.


The first private transport canonical gate was interrupted at BYONM: an
independent quota package test accidentally overwrote its remote ESZIP input.
Source and 17 completed stages are preserved under private-transport-first-failed,
with explicit expected/observed artifact hashes. This is invalidated evidence,
not a complete pass. No new benchmark ran. Before rerunning, the manifest tool
now checks source and completed artifact hashes at every stage boundary; its
controlled artifact/source collision regression passes. Independent output paths
are isolated.

The second private transport gate passed 37 functional stages and startup, then
the old Go image was OOM-killed during the first S3 concurrency-8 benchmark
sample. Its 56/60 partial samples are invalid. Source, completed artifact hashes,
container state and the failed image are frozen under
`private-transport-second-failed`; see HOST_MEMORY.md.

The canonical source now adopts temporary stream/copy quota fixes and serialized
Go/glibc allocator release at 70% cgroup pressure. The exact adopted quota image
passed 4/4 equivalent controls and 16/16 separate native-defect/Go-fix
observations. The final memory candidate passed 101/101 core comparisons, all
package race tests in 184.77s, and a fresh 30/30 one-container workload sequence
with no errors or OOM. The optimized policy triggered two host collections
instead of the earlier candidate's 68. A complete canonical gate and alternating
native/Go performance run are next; isolated stress results are not substituted
for that comparison.

The complete host-memory/quota gate passed from 2026-09-15 03:19:16 to 03:59:55
UTC with image
`cafaedda3241cab856aa43f3c20a36290ff2720a7f8329ff37064b85682b824e`.
All 39 stages completed: package races (runtime 172.087s), core 101/101, tmp quota
4/4 equivalent plus 16/16 defect/fix observations, and every prior functional
stage. The 60 alternating performance samples had zero errors. Go/native median
RPS ratios were 0.62 hello c1, 0.35 hello c16, 0.46 JSON, 0.35 crypto, 0.62
binary, 0.66 cold, 0.94/0.93 embedding, and 0.41/0.46 S3. Both containers stayed
running without OOM. This is the latest measured bounded snapshot; full parity
remains unfinished.

## Exact runtime initialization boundary

An expanded native oracle showed that the former Go worker kept init-only sync
filesystem APIs enabled for an entire dynamic import. Native instead closes the
window after the initial V8 module-evaluation turn: static dependency work,
microtasks, resolved promises, memory-backed static reads and data-URL fetches
remain inside it, while WebCrypto, actual network and timer continuations do not.

The v4 independent engine adds a private one-shot `deno_core` boundary and a
trusted static wrapper. Static/archive async reads now settle from their immutable
snapshots so their timing matches native. The corrected candidate passed all 18
paired observations, 12/12 inspector combinations, the complete BYONM matrix,
and the `internal/runtime` race package in 171.949s. Old/stock standalone archives
are rejected unless the checked manifest includes `runtime-init-v1`.

The complete canonical gate then passed from 2026-09-15 05:06:46 to 05:46:53
UTC with Go image
`9eba05b570d46e8936561d14dd047a4c9354e3412329d2d8a90312f5a995b04d`.
All 40 stages completed, including the 189.991s runtime race package and 18/18
runtime-initialization rows. The 60 alternating performance samples had zero
errors and both containers remained running. Go/native median RPS ratios were
0.62 hello c1, 0.33 hello c16, 0.41 JSON, 0.36 crypto, 0.68 binary, 0.62 cold,
0.96/0.90 embedding, and 0.43/0.47 S3. Frozen source, artifacts and image IDs are
in `archive-runtime-init-v4.json` and `COMPARISON-runtime-init-v4.md`. Full native
parity remains unfinished.

## Request phase and idle timeout boundary

On 2026-09-15, a raw-socket baseline found that Go applied
`--request-read-timeout` to a streaming request body after its headers, while
native pauses that timer once the request reaches the worker. Go now clears the
read deadline at the active transition. It also matches native's empty main
worker 504 and clean EOF after a response stream stalls. The staged candidate
passed 40/40 equivalent HTTP/TLS observations; four additional rows record that
native permits a second keep-alive request after the deadline while Go closes
it. `--request-buffer-size` is now accepted and plumbed into both forwarding
transports. Values 1 and 16384 work in both runtimes; native zero stalls its
first request while Go retains a usable transport default. The complete
canonical gate passed from `2026-09-15T06:23:00Z` to `2026-09-15T07:04:13Z`
with Go image
`b46588ef6d5d76071f90adb851861610b0e4c7388c4d8c58b2e66b66bfbac939`.
All 41 stages completed; the runtime race package took 194.468s. The 60
alternating performance samples had zero response errors and no container was
OOM-killed. Go/native median RPS ratios were 0.62 hello c1, 0.36 hello c16,
0.44 JSON, 0.38 crypto, 0.66 binary, 0.63 cold, 0.97/0.92 embedding and
0.41/0.47 S3. Frozen source, reports and image identities are in
`archive-request-timeouts.json`, `source-request-timeouts.tar.gz` and
`COMPARISON-request-timeouts.md`. See [REQUEST_TIMEOUTS.md](REQUEST_TIMEOUTS.md).

## Module discovery and outbound network controls

The native source audit found that `noNpm` disables `package.json` discovery;
it does not disable explicit `npm:` specifiers. Go previously mapped the option
to Deno CLI `--no-npm`, which rejected those imports. Compilation now uses
`DENO_NO_PACKAGE_JSON=1` for this option. Because the trusted compiler bootstrap
lives outside the service tree, Go also restores manual/BYONM resolution when
the user graph discovers a `package.json` and its Deno config does not explicitly
select `nodeModulesDir`.

The staged candidate passed 16/16 paired Docker observations: explicit npm with
`noNpm`, package discovery without it, remote modules enabled/disabled, and
outbound network all/host/block/deny-all cases across native and Go. The
deny-all translation retains only `127.0.0.1` for the private authenticated TCP
engine bridge; this residual loopback capability differs from native's in-process
transport and remains an isolation boundary. The complete BYONM staging matrix
also retained 14/14 packaging, 60/60 source-absent/network-none executions and
26/26 public extraction checks. Current source passed the full Docker race suite;
the runtime package took 191.884s. See [MODULE_CONTROLS.md](MODULE_CONTROLS.md).

The canonical module-controls gate then passed from `2026-09-15T07:27:33Z` to
`2026-09-15T08:09:57Z` with Go image
`sha256:07d61a5267be076b1b4be9c9918d8d4d6c463c665ff122c0274ab972fd92795d`.
All 42 stages completed, including the 202.026s runtime race package, 101/101
core cases, 16/16 module-control observations, 40/40 equivalent request-timeout
observations plus four recorded native-defect/Go-fix observations, and every
earlier functional stage. The 60 alternating performance samples had zero
response errors and no OOM kill. Go/native median RPS ratios were 0.59 hello c1,
0.46 hello c16, 0.45 JSON, 0.48 crypto, 0.78 binary, 0.62 cold, 0.95/0.90
embedding and 0.47/0.45 S3. Frozen reports, image tags and source archive are
in `archive-module-controls.json`, `source-module-controls.tar.gz` and
`COMPARISON-module-controls.md`. Full native parity remains unfinished.

The follow-up permission-controls gate passed from `2026-09-20T03:12:18Z` to
`2026-09-20T03:54:14Z` with Go image
`sha256:38f3d1893c2c24eb5f4fbbaead56fbe78065bc1ffd9e31b0590dab7f724af527`.
The explicit `allow_run` probe confirms the public native adapter rejects
subprocesses in both runtimes; the Go process retains `deny_run` and `deny_ffi`
because the patched engine uses the latter for the post-initialization crypto
boundary. All 42 stages completed, including the 209.152s runtime race package,
20/20 module-control observations and 60 performance samples with zero response
errors or OOM. Go/native median RPS ratios were 0.62 hello c1, 0.45 hello c16,
0.45 JSON, 0.39 crypto, 0.83 binary, 0.56 cold, 0.95/1.02 embedding and
0.41/0.45 S3. Frozen reports, image tags and source archive are in
`archive-permission-controls.json`, `source-permission-controls.tar.gz` and
`COMPARISON-permission-controls.md`. Full native parity remains unfinished.

The allow-all permission correction gate passed from `2026-09-20T04:03:50Z` to
`2026-09-20T04:44:53Z` with Go image
`sha256:c14040035ae6f04b6260ef2953517f7a3eaef87ad24746fa9f7fdd8f75b21335`.
The Go host now expands Deno net/read/write/import/sys capabilities for
`permissions.allow_all`, keeps envVars scoped, and preserves the public
subprocess/FFI denials. All 42 stages completed, including 101/101 core cases,
18/18 initialization cases, 22/22 module-control observations and all-package
race tests. The alternating Docker benchmark retained 60 samples with zero
response errors or OOM. Go/native median RPS ratios were 0.61 hello c1, 0.37
hello c16, 0.43 JSON, 0.39 crypto, 0.67 binary, 0.62 cold, 0.96/0.91
embedding and 0.43/0.45 S3. Raw native/Go permission diagnostics remain
backend-specific for missing paths and env access; capability classes match in
the bounded probe. Frozen reports, image tags and source archive are in
`archive-allow-all.json`, `source-allow-all.tar.gz` and
`COMPARISON-allow-all.md`. Full native parity remains unfinished.

## 2026-09-20: transport, module and S3 boundary expansion

Candidate image `sha256:ce6cfd6f63c01ecd6a92520ce4fa36158469a44a3f4aaecf3206ef58be2245c2`
adds the requested boundary validation without changing the frozen allow-all
gate. The HTTP probe passed 20/20 observations covering cleartext HTTP/2 prior
knowledge, TLS transport, slow uploads, streamed response backpressure,
parallel HTTP/2 reuse, and main/user WebSocket idle and long-lived cases. The
native user-worker WebSocket failure is a stable 502 in the pinned image; Go
now returns the same 502 after preserving the gateway boundary. The existing
transport probe passed 26/26 and the request-timeout probe retained 40/40
equivalent observations plus four explicitly recorded native keep-alive
differences.

Module controls passed 24/24, including npm discovery/explicit npm, remote
module policy, allow-net/deny-net, allow-all, and loopback fetch, Deno-connect,
Node-net and Node-http isolation. BYONM passed 14/14 packaging, 60/60 source-absent offline
execution and 26/26 extraction observations. The independent ESZIP extraction
probe passed 42/42 cases and the binary stdout probe passed 4/4. Reports are
`module-controls-boundaries-functional.json`,
`byonm-boundaries-functional.json`, `unbundle-boundaries-functional.json` and
`bundle-stdio-boundaries-functional.json`.

S3 passed 17/17 local-MinIO contracts, 4/4 controlled 503 retry/cancellation
cases, 2/2 50 MiB retention cases and a 40-iteration stream close/reuse soak
on both runtimes. The retry probe accepts the native
supervisor's observed bare 503 race as well as its structured 500 and retains
the raw response; Go returns the structured `WorkerRequestCancelled` response.
These reports are `s3-boundaries-functional.json`,
`s3-retry-boundaries-functional.json`, `s3-memory-boundaries-functional.json`
and `s3-longrun-boundaries-functional.json`.
They do not establish AWS-provider, network-partition or multi-hour soak
equivalence. The consolidated candidate evidence is in
`reports/BOUNDARIES-candidate8.md`.

The loopback hardening is an intentional architectural difference: Go workers
use a private authenticated loopback TCP control listener, so bootstrap captures
the host's private engine calls while rejecting application loopback targets,
including static `node:http`/`node:https` imports and Agent connection creation.
The native comparison container can reach its own public listener, and that
baseline is retained in the raw module-control report. Host tests for the
changed engine/runtime/S3 packages passed with `go test
./internal/engine ./internal/runtime ./internal/s3fs`.

## 2026-09-22: final source full gate and performance

The final source completed the canonical Docker gate from
`2026-09-22T05:51:21Z` through `2026-09-22T06:38:25Z`. All **42 stages** passed,
including the all-package `go test -race` run, **101/101** core comparisons,
**18/18** runtime-initialization checks, **24/24** module-control observations,
**17/17** S3 contracts, **8/8** rate-window observations, and the BYONM, ESZIP,
lifecycle, telemetry, pool, cleanup and timeout suites. The artifact ledger is
`reports/verification.json`, with the rendered comparison in
`reports/COMPARISON.md`.

The final Go image is `go-edge-runtime:local`, digest
`sha256:61f123bb0db1f5e0efbc8f3c3b5d1ebdbb309eecdfda259df2f023ca39124b69`.
The pinned native image is
`sha256:4ddc035dcf37b087ff06a38e54036867e4d82ce3c70b6a0567825c878e984e06`.
The final expanded HTTP/2/TLS/backpressure/WebSocket probe passed **20/20** in
`reports/http2-timeout-edges-final.json`; the S3 stream close/reuse probe passed
40 iterations per runtime with no `Uncaught` logs in
`reports/s3-longrun-final.json`; and the loopback/module matrix passed **24/24**
in `reports/module-controls-final.json`.

The three-round benchmark recorded **60 samples with zero response errors**.
Median Go/native throughput ratios were 0.65x/0.56x for hello at concurrency
1/16, 0.62x JSON, 0.64x crypto, 0.69x binary, 0.62x cold start, 0.91x/0.93x
GTE embedding at concurrency 1/4, and 0.40x/0.46x S3 at concurrency 1/8.
The Go host remains slower and uses more working set in most request workloads;
these measurements are local capacity evidence, not an SLO or cloud result.

The loopback boundary allows only the runtime-configured public HTTP/TLS ports,
which native user workers use for internal main requests. Other `127/8`,
IPv4-mapped IPv6, localhost, `::1` and `0.0.0.0` targets are rejected across
fetch, Deno connect, Node net and Node HTTP(S); dynamic named/default imports of
`node:net`, `node:http`, `node:https`, `node:tls` and `node:http2` now use the
same private module-closure guard, and the bounded WebSocket probe checks the
user upgrade path. The final module report contains these dynamic checks and
confirms the guard is absent from the user global object. This is an intentional
Go architecture difference and is described in `docs/MODULE_CONTROLS.md`. Full
native parity remains unfinished
because the exhaustive ESZIP/BYONM/workspace, S3 provider-fault and shutdown,
resource/GC, telemetry attribution and protocol edge matrices listed in
`docs/COMPATIBILITY.md` are still open.

## 2026-09-22: S3 read-lifetime correction and final rerun

The earlier S3 multipart failure was traced to binding a persistent provider
body to the individual private control-RPC context. Deno reads one chunk per
RPC, so that context is already cancelled when the next chunk is requested. Go
now binds the body and a ranged retry to the worker filesystem lifetime, keeps
bytes returned together with `EOF`, releases the body only on a zero-byte EOF,
and resumes one retryable body failure with `Range: bytes=<offset>-`. The
regressions are covered by `TestReadUsesFilesystemContext` and
`TestReadResumesTransientBodyFailure`, and `go test -race ./internal/s3fs`
passes.

The canonical Docker gate was rerun from `2026-09-22T07:09:39Z` with
`RUN_BENCHMARK=1`. `reports/verification.json` is `status=passed`,
`stage=complete`, with all **42 stages** complete: **101/101** core cases,
**18/18** runtime initialization rows, **24/24** module controls, **17/17** S3
contracts, and the ESZIP/BYONM, lifecycle, telemetry, pool, cleanup, timeout,
network and resource stages. The measured Go image is
`sha256:4a9624a9524f41ef96564753036d747e7503290cdac4da688828169297b46e9f`;
the pinned native image remains
`sha256:4ddc035dcf37b087ff06a38e54036867e4d82ce3c70b6a0567825c878e984e06`.

Post-gate Docker probes passed **20/20** HTTP/2/TLS/backpressure/WebSocket
cases (`reports/http2-timeout-edges-post-s3.json`), **60/60** stream close and
reuse iterations per runtime with no uncaught logs
(`reports/s3-longrun-post-s3.json`), **4/4** configured retry cases
(`reports/s3-retry-post-s3.json`) and **24/24** module-control rows
(`reports/module-controls-post-s3.json`). Host-level S3 fault injection also
covers transient body closure and verifies a ranged resume. These are local
MinIO and loopback results; AWS provider faults, network partitions, shutdown
drain and multi-hour behavior remain open.

The refreshed benchmark contains **60 samples**, three rounds per workload,
10 seconds per sample and zero response errors. Median Go/native throughput is
0.64x/0.44x for hello at concurrency 1/16, 0.56x JSON, 0.58x crypto, 0.69x
binary, 0.58x cold, 0.93x/0.93x GTE embedding at concurrency 1/4, and
0.49x/0.42x S3 at concurrency 1/8. First user request medians are 1588.39 ms
Go versus 54.03 ms native; warm-cache new-worker medians are 90.89 ms versus
62.38 ms. The user-approved performance gap is measurable and has no observed
request errors, but Go remains slower and uses more working set in most HTTP/S3
workloads.

The runtime-init report records one native-only `crypto` timing variation where
the pinned image returned `asset` instead of the intended `PermissionDenied`;
the Go result remains strict and the raw row is retained as
`native_variation`. Full production parity is still not claimed: exhaustive
ESZIP/npm/BYONM/workspace and peer-resolution edges, AWS S3 failure/shutdown
behavior, exact GC/CPU/memory accounting, complete telemetry attribution,
protocol frame/flow-control combinations, and an OS-level network policy that
prevents user functions from reaching any other loopback service remain open.
Current evidence supports staging/canary evaluation, subject to those gates.

## 2026-09-22: managed npm peer-context boundary

The Go ESZIP bundler now handles Deno managed npm IDs that carry peer
resolution context, such as `react-dom@18.3.1_react@18.3.1`. The context suffix
stays in the ESZIP package snapshot and dependency indices, while package files
are materialized at the native `node_modules/localhost/react-dom/18.3.1` base
version path. Extraction emits a registry-compatible base request in the
private package manifest, so the independent Deno resolver can load the peer
package offline.

The bundler also searches the Deno 2.1 workspace `.deno` materialization. This
closes the previous fresh-private-cache failure where `DENO_DIR/npm` contained
registry metadata but no unpacked `package.json` files. A focused unit test
covers scoped IDs, peer snapshot links, base-version paths and extraction.

`python3 scripts/probe_npm_peer.py --go-image go-edge-runtime:peer-test` passed
both native and Go producers and all four native/Go consumers. Each consumer
ran with `--network none`, the source tree was not mounted, and the function
returned `{"kind":"object","marker":"peer-ok"}`. The immutable raw result is
`reports/npm-peer-context.json`. This verifies one peer-context layout; multiple
contexts that require different dependency links under the same physical
name/version, registry credentials, workspace/BYONM resolution and package
asset edges remain separate parity work.

The post-gate S3 stream close/reuse soak was extended from 60 to **120
iterations per runtime** after initializing both disposable MinIO buckets;
native and Go passed with no uncaught worker events. The raw result is
`reports/s3-longrun-120.json`. Host fault tests now also cover provider HEAD
errors, recursive DeleteObjects per-object errors, background PutObject failure
on close and draining a task registered during an existing flush. These checks
exercise error/close ordering but remain local HTTP/MinIO evidence; AWS
provider faults, network partitions and multi-hour shutdown behavior remain
open.

The same source revision was rerun through the expanded transport and module
matrices: `reports/http2-timeout-edges-peer.json` passed **20/20** HTTP/2/TLS,
slow-upload, streamed-backpressure, long-reuse and WebSocket observations per
the native/Go pair; `reports/module-controls-peer.json` passed **24/24**
noNpm, remote-module, outbound-permission, subprocess and loopback rows. The
loopback rows prove the Go application guard rejects a second listener and
allows only configured public ports. They do not prove an OS-level network
namespace or firewall policy, which remains a deployment gate for shared-host
operation.

## 2026-09-22: canonical gate revalidation

The current source revision completed `RUN_BENCHMARK=1 bash scripts/verify.sh`
with exit code 0. `reports/verification.json` records `status=passed`,
`stage=complete`, and all **44 stages** complete. The gate included **101/101**
core comparisons, **18/18** runtime-initialization rows, **24/24** module
controls, **17/17** S3 contracts, and the ESZIP/BYONM, lifecycle, telemetry,
pool, cleanup, timeout, resource and benchmark stages. Host `go test ./...`,
`go vet ./...` and Python script compilation also passed after the Docker run.

The measured Go image is `go-edge-runtime:local`
(`sha256:6c3b3527f2d9617848f79629ea9b4b5b1d5ff6db64a66d32136c1a3d0aef3cbb`);
the native reference is pinned to
`supabase/edge-runtime:v1.76.2@sha256:edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899`.
The benchmark contains **60 samples with zero response errors**. Go remains
slower in ordinary HTTP and S3 workloads, while embedding is close to native;
the detailed medians and cold/warm startup measurements are in
`reports/COMPARISON.md` and `reports/performance.json`.

The targeted follow-up evidence remains valid: HTTP/2/TLS/backpressure and
WebSocket **20/20**, managed npm peer-context **2/2** producer bundles plus
**4/4** offline consumers, the colliding peer-context fixture **2/2** producer
bundles plus **4/4** cross-consumers, and S3 stream close/reuse **120
iterations per runtime**. The disposable Compose services were stopped after
verification.
This raises the staging/canary confidence but does not close the production
gates in `docs/COMPATIBILITY.md`: exhaustive ESZIP/BYONM/workspace and peer
layouts, AWS S3 faults/partitions/shutdown, exact resource and telemetry
accounting, protocol edge combinations, and OS-level loopback isolation remain
open.

## 2026-09-22: Linux loopback owner policy

The private Go worker bridge now has a deployment-enforced loopback policy. The
new `--loopback-policy`/`EDGE_RUNTIME_LOOPBACK_POLICY` setting supports
`disabled`, `best-effort` and `required`. In required mode, Docker grants
`NET_ADMIN`, Go installs unique `iptables` and `ip6tables` owner chains for
UID/GID 65532, and user workers run under that identity. Established replies,
the authenticated control listener and configured public HTTP/TLS ports are
allowed; new connections to other loopback destinations are rejected. The
worker tree is chowned before the child starts so compiled workers retain the
same Deno/V8 behavior under the restricted identity.

The rebuilt image `go-edge-runtime:local` has digest
`sha256:6c3b3527f2d9617848f79629ea9b4b5b1d5ff6db64a66d32136c1a3d0aef3cbb`.
`python3 scripts/probe_loopback_policy.py --image go-edge-runtime:local`
passed: the delayed user request completed, a UID-65532 worker was observed,
the configured public port connected, and fresh UID-65532 connections to a
root-owned second listener on IPv4, `::1`, and IPv4-mapped IPv6 were rejected.
The probe now enables IPv6 explicitly and checks `/proc/net/if_inet6` contents
instead of its zero-sized procfs stat, so the report captures active IPv6
behavior as well as both firewall families. The probe is now a dedicated stage
in `scripts/verify.sh`.
This closes the previously open Docker owner-policy gate for this Linux mode;
network namespaces, DNS rebinding, non-Linux policy implementations and full
ESZIP/BYONM/workspace, AWS S3 fault/shutdown, exact resource/telemetry and
protocol-combination parity remain open.

## 2026-09-22: policy-enabled performance rerun

Using the same policy-enabled image and the pinned native image, the alternating
benchmark completed **60 samples** (three rounds, 10 seconds per workload) with
zero response errors. Go/native throughput ratios were **0.58x/0.38x** for
hello at concurrency 1/16, **0.43x** JSON, **0.39x** crypto, **0.64x** binary,
**0.60x** cold start, **0.94x/0.94x** embedding at concurrency 1/4, and
**0.47x/0.44x** S3 at concurrency 1/8. The detailed medians, p95 latency,
working set and CPU samples are in `reports/performance.json` and
`reports/COMPARISON.md`; the accepted performance gap remains measurable and
does not constitute an SLO or production-capacity claim.

## 2026-09-22: colliding managed npm peer contexts

The Go ESZIP bundler now preserves Deno's copy-indexed managed npm directories
when the same package version is resolved under different peer contexts. A
deterministic local registry fixture resolves `package-dep@3.0.0` once with
`package-peer@4.0.0` and once with `package-peer@5.0.0`; Go discovers both
`node_modules/.deno/package-dep@3.0.0` and `_1`, emits separate native VFS
folders, and retains the peer-specific snapshot links.

`python3 scripts/probe_npm_peer_collision.py` passed **2/2** native/Go
producer bundles and **4/4** source-absent, `--network none` consumers. Each
consumer returned `a:dep-peer4:peer4|b:dep-peer5:peer5`; the report is
`reports/npm-peer-collision.json`. The probe is now a stage in
`scripts/verify.sh`. This closes the tested two-copy collision shape; registry
credentials, workspace/BYONM combinations, package assets and broader peer
graphs remain open.

## 2026-09-22: private scoped registry credential hygiene

`scripts/probe_npm_registry_auth.py` now runs a deterministic scoped private
registry fixture through both pinned Docker producers. The registry requires
`Authorization: Bearer MeowMeowToken`; both producers completed successfully,
all observed registry requests carried that header, and the token bytes were
absent from both generated ESZIP archives. The two archives were then consumed
with source and network absent in all four native/Go producer-consumer
combinations, each returning `{"value":"private-ok"}`. The probe is a
canonical `npm-registry-auth` stage in `scripts/verify.sh` and its raw evidence
is `reports/npm-registry-auth.json`.

This closes one scoped token-auth and archive-hygiene shape. npmrc precedence,
environment/config credential sources, mirrors, workspace protocol, broader
BYONM combinations, registry failures and multi-registry graphs remain open.

The new `s3-provider-faults` Docker probe adds **6/6** native/Go cases for
initial GET failure, truncated whole-file reads and close-time PutObject
failure. Both runtimes now surface whole-file provider/body errors with the
same `Error` class; exact provider messages differ. Go's one-range recovery
remains limited to an already-open streaming handle, where
`internal/s3fs/TestReadResumesTransientBodyFailure` passes. The fixture is
local deterministic HTTP fault injection and does not close AWS partition,
provider-specific retry, or multi-hour shutdown gates.

## 2026-09-22: extended HTTP/2 and WebSocket combinations

The new `scripts/probe_http2_ws_extended.py` probe passed **12/12** cases across
the pinned native image and the Go image. It verifies negotiated WebSocket
subprotocol visibility (`chat`), server close code 1008, binary echo followed by
client cancellation, a 512 KiB HTTP/2 streamed response, HTTP/2 client
cancellation followed by a healthy request, and a one-second slowloris header
timeout. The Go bootstrap now publishes the negotiated server protocol on the
WebSocket object, matching the pinned Supabase runtime's observable behavior.
The probe is a canonical `http2-ws-extended` stage in `scripts/verify.sh` and
writes `reports/http2-ws-extended.json`. This closes those bounded combinations;
exhaustive frame/extension/flow-control matrices, TLS/ALPN permutations and
long-duration connection soak remain open.
