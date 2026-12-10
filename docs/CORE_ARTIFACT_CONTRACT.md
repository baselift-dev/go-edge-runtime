# Core artifact semantic contract

The checked-in registry and validator are the production contract. They are
reviewed source inputs and must never be regenerated from admission evidence.
The contract now expects 52 stages and 89 artifacts. A fresh formal run for this
89-artifact revision is pending; the historical files under `reports/` predate
the engine image attestation and are not current release evidence.

## Result and commands

```sh
python3 scripts/core_artifact_contract.py
python3 -m unittest scripts.test_core_artifact_contract
```

The first command requires a newly completed formal report. The mutation suite
uses fixed contract data for schema and semantic attacks. It also retains a live
evidence test, which must fail closed while only the historical failed report is
present.

`scripts/core_artifact_contract.json` is the machine registry. It covers every
`(stage, artifact)` pair and pins top-level type/keys, exact row counts, exact
case-identity multisets, row shapes, source path sets, and specialized contract
kind. Running inventory generation at admission time would let a forged report
define its own contract and is prohibited.

## Contract classes

The 89 artifacts have three structural families:

* 35 list JSON artifacts: require the exact row count, exact identity
  multiset, allowed row shape, all declared `pass == true`, every declared
  `verified_difference == true`, and runtime/image cross-binding.
* 39 object JSON artifacts: require exact top keys and specialized semantic
  validation. Environment/provenance objects bind source paths and hashes,
  immutable image IDs, resource limits, and timestamps to their owning stage.
* 15 ESZIP artifacts: require the manifest digest, `ESZIP2.3`, a successful
  `internal/eszip.Parse`, a nonempty module graph, exact module count, and the
  same digest in `byonm-functional.json.archive_sha256` when applicable.

Every JSON parser must reject duplicate keys and non-finite numbers. Every
artifact must have exactly one owning stage, a manifest digest, a positive size,
and freshness after `started_at_ns`. With the current second-resolution
`finished_at`, allow at most one second after the recorded stage finish because
valid artifacts are observed up to 0.756 seconds later. Schema v3 should record
per-stage nanosecond start/finish and `{sha256,size_bytes,mtime_ns}` to remove
that tolerance.

The actual stage execution sequence is:

```text
setup, engine-tests, core, nested-options, core-isolation,
namespace-accessors, runtime-init, module-controls, loopback-policy, s3,
s3-options, s3-retry, context-options, rate-window, legacy-network,
private-transport, tmp-quota, s3-memory, s3-provider-faults, operations,
unbundle, bundle-stdio, byonm, npm-peer-context, npm-peer-collision,
npm-registry-auth, differences, lifecycle, cli, cli-extra, network,
http2-ws-extended, watcher, request-timeouts, logging, main-exit, cpu-zero,
resources, prelistener, inspector, telemetry, pool, cleanup, wait-until,
worker-options, soft-retirement, environment, startup, benchmark,
http2-timeout-edges, s3-longrun, s3-large-delete
```

Do not enforce timestamp monotonicity using the current `required_stages`
ordering: its final stages are ordered differently from actual execution.

## Specialized contracts

* `functional.json`: exact 118 named cases, `total == passed == 118`, every
  native/Go `pass` and comparison `equal` true, and exactly 366 HTTP
  observations with the registered `(base,path,method)` identity multiset.
  Timing-dependent probes omit intermediate polls and retain exactly one
  terminal response, so scheduling cannot change the observation count.
* `s3-functional.json`: exact 17 named cases, `total == passed == 17`, with the
  same recomputation and native/Go checks as core.
* `buildx-inspect.json`: the exact `go-edge-buildx-inspect-v2` Docker/Buildx
  commands and run-derived writable config path; byte-for-byte version stdout
  and stderr with separate hashes (stderr must be empty); parsed plugin version,
  commit and raw output; the canonical, non-symlink regular Buildx executable's
  full host-runtime identity, stable size and SHA-256; and a strictly parsed
  running `default` builder using the `docker` driver and `linux/amd64` node.
* `engine-build-manifest.json`: schema 1, Deno 2.1.4,
  `x86_64-unknown-linux-gnu`, the exact four capabilities, all content digests,
  toolchain image digest, exact typed build flags, and build-input source
  bindings.
* `engine-image-attestation.json`: exact collect schema and source paths; the
  terminal source snapshot; complete canonical engine/Go/test image records and
  immutable IDs; the raw and parsed engine build manifest; embedded runtime
  pins; identical engine artifacts in all three images; and the test-image Go
  wrapper hash. Its whole `verification_sha256` describes the pre-setup journal
  and is deliberately not compared to the terminal journal, which contains the
  attestation's own hash.
* `loopback-policy-docker.json`: required policy, `NET_ADMIN`, UID 65532, exact
  seven true checks, at least one worker process, `status == passed`, and Go
  image reference binding.
* `runtime-init-functional.json`: exact 28-row native/Go cross product for the
  fourteen registered modes. Expected and observed values are independently
  recomputed. The native WebCrypto timing variation is accepted only for the
  three init-time WebCrypto modes and only as the exact final
  `PermissionDenied` to `asset` substitution; Go remains strict. The
  `crypto-order` row separately binds the documented native/Go microtask-order
  difference introduced by the fail-closed wrapper.
* `runtime-init-crypto-stress.json`: exact 128 strict Go `/crypto` trials in
  sixteen fresh eight-request containers, exact resource and loopback-policy
  settings, immutable image binding, exact unique request nonces, 128 distinct
  module-instance UUIDs, recomputed zero-leak summary, fatal-log rejection,
  ordered nanosecond batch intervals, final running/non-OOM/zero-restart state,
  PID samples and high-water, per-batch ID/name/label absence, and stable-label
  global initial/final zero residue.
* `legacy-network-functional.json`: 12 equivalent rows and one hardening row;
  all declared pass verdicts true.
* `tmp-quota-functional.json`: four equivalent controls and 14 ordinary
  registered differences have exact runtime/mode results. Concurrent copy is a
  separate 60-trial contract: 30 fresh containers per runtime in alternating
  order, with exact native and corrected-Go results on every trial. The
  validator recomputes the summary and classification from the raw trials,
  checks immutable image IDs, observed container limits and labels, request and
  post-run state, log hashes, cleanup and daemon absence, and rejects timeouts
  or any residue. The paired matrix must finish within 900 seconds.
* `tmp-quota-environment.json`: binds the concurrent-copy run ID, policy,
  resource limits, immutable native/Go image IDs, canonical source hashes, and
  pre/post global cleanup evidence to the same run.
* `s3-provider-faults.json`: exact three modes and six `(runtime,mode)` cases;
  status passed and all case pass verdicts true.
* `http2-ws-extended.json`: exact 12 `(runtime,case)` rows and passed status.
* `cleanup-functional.json`: exact ten runtime/case rows. Go zero-deadline
  cleanup must replace the worker immediately. Native `count=1` has the same
  requirement; native `count=0` may initially retain the identity only when the
  early-termination marker arrives within three seconds and a subsequent
  identity check proves replacement. The validator recomputes this branch and
  its compatibility-difference classification from raw fields.
* `byonm-functional.json`: bundle 14, execution 60, unbundle 26, exclusion 1,
  exact identities, exact 15 archive hashes, and 52 source bindings.
* `npm-peer-context.json` and `npm-peer-collision.json`: bundle 2 and execution
  4 with exact producer/consumer/archive identities and all pass verdicts true.
* `npm-registry-auth.json`: the same 2/4 matrix plus
  `allAuthorized == true`, positive request count, and no credential leakage.
* `known-differences.json`: exact names `npm-file-offset-eof` and
  `npm-bare-require-error`; recompute `different` from case equality. Do not pin
  equality false forever, because a corrected implementation may improve it.
* `inspector-functional.json`: exact 12 `(runtime, mode, inspectMain)` rows.
  TypeScript and package-boundary CommonJS `.js` workers must complete discovery,
  breakpoint, reconnect and response checks in both runtimes. The pinned native
  runtime must also reproduce, with Inspector enabled, rejection of a package
  whose user-worker `main` is `.cjs` as an exact HTTP 500, response header/body,
  structured BootFailure and log-marker contract, while Go must complete the
  same `.cjs` CDP session and exact response. This defect/fix observation is
  separate from the equivalent CommonJS `.js` checks.
* `watcher-current.json`: exact native/Go runtimes and the three nested target
  observations: tmp and physical return the registered `TypeError`, while node
  exposes neither Deno nor watcher and returns `{ok:true}`.
* `http2-timeout-edges-environment.json`: exact ten case names and exact
  cross-product with the 20 functional rows.
* `cold-start.json`: exact six `(runtime,round)` samples, rounds 1..3, finite
  nonnegative measurements, and recomputed per-runtime medians.
* `performance.json`: exact ten workloads, three rounds, two runtimes and 60
  samples; all load-generator exit codes and errors zero, requests positive,
  finite nonnegative metrics, exact ten summary rows, and summaries recomputed
  from raw samples. No performance threshold is added because this gate records
  an accepted performance difference.
* `environment.json`: native source commit/clean state, all source bindings,
  and exact native/Go/engine/test/S3 image identities. The current environment
  source map must exactly equal the manifest's canonical source inventory,
  including directory symlinks encoded by their link target.
* `s3-longrun-functional.json`: exact native/Go cases, 120 iterations each,
  at least one boot event, no uncaught exception, passed status, and images.
* `s3-large-delete.json`: exact native/Go cases, native remaining 1001, Go
  remaining 0, both cleanup return codes zero, fixture hash bound to source,
  passed status, and images.

## Generic forbidden-status evaluation

Across the current JSON artifacts, `status` fields include expected HTTP
integers, OpenTelemetry status objects, and explicit gate verdicts. The exact recursive
scan for string `blocked` or `diagnostic_passed` has no current false positive,
but it also does not establish success for artifacts without a status field.

An arbitrary string scan for `fail` or `blocked` would reject 22 current valid
artifacts at 80 values. Expected negative evidence contains HTTP 500/504,
`user-upgrade-failed`, deliberate corrupt-ESZIP `runtime failed` output,
`copy-failed`, injected fault logs, and known native failures. The safe rule is:

* Validate only registry-declared verdict paths: root `status`, row `pass`, row
  `verified_difference`, and comparison `equal`.
* Treat numeric HTTP `status` using each scenario's expected value, never as a
  global success/failure verdict.
* Never classify log text, response bodies, explanations, exception messages,
  or expected negative outcomes by substring.
* Keep a narrow exact `blocked`/`diagnostic_passed` defense only at explicitly
  declared gate-status paths; do not recursively apply it to arbitrary payloads.

## Missing evidence that requires producer/schema work

Five current JSON artifacts have no image field: `functional.json`,
`s3-functional.json`, `operations.json`, `known-differences.json`, and
`lifecycle-functional.json`. Bind them through an immutable stage-level image
record now, then add artifact-local image IDs on the next producer run.

Many JSON artifacts still lack a top-level generation time or artifact-local
source provenance. Until producers are upgraded, stage time, manifest
`started_at_ns`, file `mtime_ns`, and the canonical source snapshot provide the
binding. A future schema should put start/finish/source snapshot and image IDs
in every artifact or immutable stage envelope.

The `engine-tests` stage produces `engine-tests.json` plus its hashed JSONL event
stream. The contract recomputes terminal package/test results and pins every
test identity and action, the race flag, test image ID, source snapshot,
start/finish, and status. Adding or removing a test therefore requires an
explicit registry update; an ESZIP archive alone is never accepted as proof
that Go tests ran.

The Deno echo and engine toolchain images also appear outside the top manifest
image set. Promote them to named manifest images or an explicit external-image
allowlist so every image is content-addressed through one trust root.

## Mutation coverage

`test_mutations.py` executes these admission attacks entirely in temporary
directories: synchronized artifact/hash semantic failure, aggregate count
tampering, single-case failure, S3 failure, exact-case replacement, wrong image
cross-binding, failed root status, cleared verified difference, source drift,
out-of-stage time, BYONM archive cross-hash drift, benchmark errors, known
difference counter forgery, HTTP/2 environment/functional case mismatch, and
watcher nested-semantic drift. It also verifies that expected negative text is
accepted, nested expected `status: failed` is not treated as a gate verdict,
duplicate JSON keys fail closed, booleans cannot impersonate numeric values,
environment resource-limit drift is rejected, BYONM source omission is
rejected, benchmark resource fields cannot disappear, and npm credential-leak
evidence cannot be cleared by keeping the aggregate status green.

The registry closes synchronized-hash semantic tampering. It does not prove who
created an otherwise semantically green report. A production trust root still
requires CI/OCI attestation or signed provenance over the manifest, registry,
source commit, images, and runner identity.

## WorkerAlreadyRetired one-shot retry addendum

The 5-hour soak exposed a main-fixture create/fetch retirement race that also
exists in the pinned native runtime. Retry is therefore an explicit bounded
contract, not an ignored log string.

Add an isolated native/Go probe to the existing lifecycle stage. It should
record six exact `(runtime,case)` rows for `once-get`, `once-post`, and
`always-get`, with counter snapshots before and after each request:

* `once-get` and `once-post`: HTTP 200 with the exact original result and exact
  counter delta `{attempted:1,recovered:1,failed:0}`.
* `once-post`: a body-reading fixture must additionally return the original
  payload and one user-code read, proving request replay rather than an empty or
  duplicated body.
* `always-get`: HTTP 500 with exact `WorkerAlreadyRetired` body and delta
  `{attempted:1,recovered:0,failed:1}`. This case proves exhaustion after one
  retry; it must run in an isolated probe container because a production soak
  requires `failed == 0`.
* Every row has `pass is true`, the exact runtime image ID, source binding, and
  time within the lifecycle stage. If merged into `lifecycle-functional.json`,
  its registered identities/count change from six to twelve rows without
  adding a stage or artifact.

For the soak report, every retry metric must have exactly the keys
`attempted/recovered/failed`, with non-boolean nonnegative integers and
`recovered + failed <= attempted`. Recompute, per generation, from ordered
resource samples and the final drained container snapshot:

* sample counters never decrease;
* the final snapshot covers the last sample;
* after inflight drain, `attempted == recovered + failed`;
* qualification requires `attempted == recovered` and `failed == 0`;
* `worker_retry_analysis` exactly equals the recomputed rows and covers every
  container generation;
* acceptance contains `worker_retired_retries_recovered: true` and is bound to
  that recomputation.

Whether qualification requires at least one naturally observed retry is a
policy choice. Set `sum(final.attempted) > 0` if the soak itself must prove the
race was recovered; otherwise the deterministic lifecycle probe proves the
branch and a zero-retry soak remains valid.

`worker_retry_contract.py` is executable pseudocode for both report forms.
`test_worker_retry_contract.py` has 15 mutations covering a missing case,
recovery without an attempt, a hidden third retry, lost POST body, wrong image,
boolean counters, counter rollback, final/sample inconsistency, unrecovered
failure, missing generation, forged analysis, missing acceptance, and a policy
that requires actual observation.
