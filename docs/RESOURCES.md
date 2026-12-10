# Engine resource accounting

The canonical implementation uses private protocol v3 in an independently built
Deno/V8 engine, with Go owning supervision and worker lifetime. The complete
canonical gate passed on 2026-09-14 (2026-09-14T20:31:58Z to 2026-09-14T21:08:49Z),
including 40 equivalent resource observations and 10 pre-listener checks.
Its current-image three-round benchmark completed 60 samples with 0 response
errors. [Frozen comparison](../reports/COMPARISON-resources-v3.md) and
[archive](../reports/archive-resources-v3.json) record exact artifacts and images.
Full native parity remains unfinished.

A Docker functional oracle uses the pinned native image and the BYONM Go image
with identical functions, 2 CPUs, 1 GiB container memory, 64 MiB worker memory,
and identical CPU/wall budgets. [Raw baseline](../reports/resource-functional-baseline.json)
records six cases per runtime. Native passed all six; the preceding BYONM Go version
failed three: oversized ArrayBuffer allocation, off-thread PBKDF2 CPU isolation,
and CPU exhaustion during module initialization. These are functional checks,
not performance measurements; an independent engine build ran concurrently.

The staged engine adds a private inherited memfd, not a JavaScript API. The
Go host seals its size, the engine maps and closes the descriptor, and aligned
atomic values publish active-isolate CPU, V8 heap/external allocations and
allocator pressure. A CPU guard wraps actual module-evaluation/event-loop polls
and lifecycle calls. A same-process sampler updates ongoing CPU every 5 ms,
including blocked JavaScript. Completed guards publish directly. Linux rejects
reading a foreign process's thread CPU clock (`EINVAL`), so the sampler must
run in Deno. It excludes helper isolate/crypto worker threads. Existing Go-owned
ONNX CPU attribution remains separate, as in native's explicit AI scopes.

Memory is sampled at GC prologues and after event-loop polls. A custom V8
ArrayBuffer allocator refuses allocations above the configured external-memory
budget. Near-heap-limit notifications grant configured temporary headroom while
Go terminates the child. Native source contracts are in `ext/runtime/external_memory.rs`,
`crates/base/src/runtime/mod.rs` and `crates/base/src/worker/supervisor`.
The engine contains independent Deno/V8 only.

The Go-side mapping tests passed with the race detector (2.063s), covering
inherited descriptors, size sealing, concurrent close/read, and process death
midway through memory publication. The first independent engine passed all seven direct probes: a 400 ms helper-thread workload added about 2 ms to the main-isolate meter versus 410 ms to process CPU, and blocked JavaScript remained measurable. All six Go per-worker resource cases now pass, with startup/exit/protocol-isolation race tests (5.944s). [Staging archive](../reports/resource-v1-stage-manifest.json) fixes the source, engine and Go image hashes. The subsequent v2 revision adds per-poll CPU timers, documented below.
User module boot gets a private handshake so Go can start supervision before
module evaluation while HTTP forwarding waits separately for listener readiness.

At that stage, open details included exhaustive per-poll CPU timer edges, sampling/interrupt
latency, bootstrap versus user CPU boundaries, all warning/lifecycle ordering,
shutdown counters, exhaustive allocator/GC tests and inspector interactions.
In the baseline, native's uninterrupted 150/150 ms per-worker CPU case reported
about 305 ms before termination: its first alarm is the soft limit and subsequent
interval is the hard limit. A completed poll separately checks accumulated CPU.
This differs from simply comparing total CPU with the hard threshold every tick.

Additional exploratory native runs are retained in
`resource-per-request-native.json` and `resource-oneshot-native.json`.
Their initial assertions assumed the per-worker event sequence and therefore
fail for known policy differences: successful oneshot requests emit EarlyDrop;
interrupting a CPU/heap-bound request in either request policy can produce
`UncaughtException: event loop error: Uncaught null` instead of Shutdown. Module
boot CPU exhaustion still emitted Shutdown/CPUTime. These exploratory rows are
not included in the six-case per-worker equivalence count. Correct shutdown
classification and the native interruption defect need separate assertions.


The native three-path CPU oracle passed (`resource-cpu-timers-native.json`):
continuous execution reported 308 ms for soft/hard 150/150; yielding polls
reported 155 ms; a completed soft-limit poll followed by another continuous
poll reported 117 ms for 50/250. The latter stops on the first alarm of the new
poll because the worker was already retired. These measured CPU values are
functional timer evidence, not throughput results. The Go policy unit tests
and stale-sample/close race tests passed (2.068s). Protocol v2 adds per-entry
epochs and completed/active CPU fields; the first v1 source and images remain
archived separately.

## V2 staging acceptance

[Staging manifest](../reports/resource-v2-stage-manifest.json) preserves exact
source and image hashes. Independent engine probes passed **7/7**, complete Go
package tests passed with `-race` (runtime package 163.874s), and the Docker oracle
passed **34/34 equivalent observations** across per_worker, per_request and
oneshot. The three CPU timer paths measured native/Go 305/305, 154/156 and 124/120
ms. These are functional timer checks, not throughput measurements.

[Separate native defect observations](../reports/resource-v2-differences-first.json)
passed **10/10**. Eight cover CPU/memory interruptions in request policies; native
may classify these as an uncaught null exception, while Go reports the correct
Shutdown reason. Two cover zero soft / nonzero hard CPU limits during an
unyielding module boot: native's initial POSIX alarm is disarmed and it eventually
stops for wall time (995 ms CPU observed); Go enforces hard CPU time (151 ms).
These differences are excluded from the equivalent count.

The first package run failed: its read-only bind mount prevented file-fetch test
fixtures, older test helpers assumed HTTP readiness at create return, cleanup
could query an unpublished address, and an old ArrayBuffer test expected process
termination instead of the native RangeError. The readiness race and bounded
cleanup wait were fixed; the memory termination test now exhausts the reachable
heap. S3 also hit MinIO's minimum-free-space threshold; archiving only the owned
Rust build cache restored writes, without changing MinIO limits or storage.
The failed run remains in the staging manifest. The focused rerun and full suite
both passed with a writable fixture mount.

The v2 Docker engine is `go-edge-deno-engine:2.1.4-resources-v2`. Reproduce
with `scripts/verify.sh`; the resource stage records equivalent, difference and
environment artifacts separately. The subsequent v3 implementation covers exception CPU, mem-check capture fields
and pre-listener cleanup. Complete timing/interrupt, allocator and inspector
interactions still need broader validation. Previous performance results belong
to the network snapshot, not this engine revision.

## Canonical v2 acceptance

The complete gate passed: **101/101 core**, **17/17 S3**, the large-S3 memory
regression, **34/34 resource contracts**, all prior operational/CLI/network/
inspector/telemetry/pool/lifecycle checks, and BYONM's 14 packaging, 60 offline
execution and 26 extraction observations. The runtime race package passed in
157.185s. Ten resource defect observations remain separate. No performance
benchmark ran in this gate; an independent v3 source build ran concurrently with
its final functional stages. See the [frozen comparison](../reports/COMPARISON-resources-v2.md)
and [archive manifest](../reports/archive-resources-v2.json).

## V3 event and pre-listener behavior

[Staging manifest](../reports/resource-v3-stage-manifest.json) fixes the Go image,
independent Deno engine, source archive and executed evidence. The engine's 12
probes and all package tests passed; runtime race tests took 157.376s. Docker
resource observations passed **40/40**, with **10/10** separate native-defect
observations. The new cases validate all ten mem-check statistics fields, the
first exceeded capture, nonzero asynchronous exception CPU and absence of private
engine capabilities in application globals/environment. Native/Go asynchronous
exception CPU was 83/88ms per_worker and 84/85ms per_request. These are functional
checks, not throughput measurements.

The host writes notification bits in its private mapping. Deno submits native
cross-thread tasks that invoke a callback captured by the trusted bootstrap.
The bootstrap captures and deletes both native functions before importing user
code. Pending waitUntil promises publish their current count directly. Private
JavaScript signal polls and the periodic statistics timer are removed for
instrumented user workers; even unreferenced operations hid unresolved top-level
awaits from Deno. Completed modules wait in the native host loop without adding
JavaScript operations. Main/event and stock-engine paths retain their prior
behavior.

Ten paired pre-listener checks passed: completed modules and ordinary timers can
be reclaimed; waitUntil work is retained; an unresolved top-level await reports
UncaughtException; busy boot acknowledges cleanup but cannot run its beforeunload
task until JavaScript yields, so hard wall time still terminates it. Cleanup ACK
and actual exit are asserted separately. Earlier failed behavior and the direct
Deno signal/timer experiment remain in `prelistener-baseline.json`,
`prelistener-delayed-observation.json` and `prelistener-deno-liveness.json`.

Go refreshes shutdown CPU/memory at process exit and retains the pre-termination
memory sample if SIGKILL interrupts a publication. Engine failure text uses a
3072-byte UTF-8 field and explicitly marks truncation. Full long-error text and
source-location parity remain open; compiled bootstrap locations can differ
from native application locations. Other open resource work includes exhaustive
per-policy CPU rounding and AI scope timing, warning/interrupt ordering,
allocator/GC adversarial cases, and all inspector interactions. The default
Docker engine is now `go-edge-deno-engine:2.1.4-resources-v5`; its resource
protocol remains v3 and the additional capability implements the runtime
initialization boundary.

## Canonical v3 acceptance

All canonical package/race, core, S3, CLI, lifecycle, networking, BYONM,
inspector, telemetry, pool and cleanup stages passed. Resource contracts were
40/40, pre-listener contracts 10/10; ten native resource defects remain separate.
The startup/throughput phases ran after all additional prototype builds and
probes finished. Functional prototype work ran concurrently with earlier
functional stages; those observations are not performance evidence.

A later independent diagnostic found that this v3 snapshot still exposes the
stock Deno internal namespace, although its two resource callbacks are removed.
See [raw namespace baseline](../reports/core-isolation-v3-baseline.json).
The namespace removal and additional WorkerOptions conversions are separate
[staged work](../reports/nested-options-stage-manifest.json), outside this snapshot.

## Cancellation response variation

The first worker-api gate observed a native continuous-CPU request returning
empty HTTP 503 while emitting the correct CPUTime shutdown at 304 ms. Native
`crates/base/src/server.rs` checks its cancellation token after receiving the
main-worker response and can replace that response with 503. The failed gate is
retained in `archive-worker-api-first-failed.json`; a fixed ten-run native repeat
returned cancellation JSON each time (`native-resource-cancellation-repeat.json`).

The resource probe still checks shutdown type, CPU range and every memory field.
An empty native 503 is accepted only with the matching connection-aborted log;
both native and Go observations of that case are then recorded in differences,
outside the equivalent-case count. Other unexpected statuses remain failures.
No change makes the Go server randomly reproduce this native response race.
