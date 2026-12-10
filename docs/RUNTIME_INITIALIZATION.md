# Runtime initialization boundary

Supabase permits selected synchronous filesystem APIs while a user module is
being evaluated, then rejects them from request callbacks and later event-loop
work. The native source raises `RuntimeState.init` around its direct
`JsRuntime::mod_evaluate` call; `op_is_runtime_init` exposes that state only to
the runtime bootstrap.

Go executes a trusted static wrapper as the application side module. A private,
one-shot Deno/V8 callback raises the initialization state immediately before the
application graph starts. The patched engine lowers it when V8's dynamic module
evaluation call returns. Both callback names are captured and deleted before
user code runs. The application still sees its native-shaped namespace and the
same default-export fetch handling.

Static and archive assets are immutable memory-backed files in the native
runtime. Their asynchronous reads can settle during initial module evaluation.
The Go adapter therefore completes those snapshot reads from its captured sync
primitive; temporary and external files keep their asynchronous path. This
preserves the observed boundary across top-level await without keeping the flag
open for later WebCrypto, network or timer continuations.

The pinned native runtime has a timing defect when WebCrypto settles before the
engine returns from module evaluation: the user's continuation can occasionally
retain init-only synchronous filesystem access. Go closes a separate monotonic
JS latch in a reaction registered before the promise returned to user code can
settle. Startup requires the pinned `SubtleCrypto` prototype to expose exactly
twelve known methods and wraps each with a proxy. The release oracle checks all
twelve descriptors, names, lengths and invalid-receiver brand rejections. It
also checks `digest` fulfillment, rejection, unhandled-rejection delivery and
request-time behavior; it does not claim successful algorithm coverage for all
twelve methods.

The fail-closed fix has two deliberate JavaScript-visible differences. A
wrapped initialization-time call returns a new promise, so an immediately
rejected `digest("INVALID", ...)` runs a subsequently queued microtask before
the user's rejection callback; the pinned native runtime runs the rejection
callback first. `Function.prototype.toString()` also exposes the proxy/native-code
form rather than Deno's implementation-source string. In addition, settlement
of an initialization-time WebCrypto promise closes the monotonic latch even when
application code does not await that promise. Later top-level work can therefore
lose init-only synchronous filesystem access earlier than on native. The release
contract tests the microtask ordering explicitly and treats this earlier closure
as the security correction for the native capability leak.

The standalone package advertises `runtime-init-v1`. Startup verifies the
capability manifest and the exact `denort` archive hash. An old or stock archive
is rejected because its timer approximation is observably different.

## Executed comparison

The historical
[`runtime-init-functional-stage.json`](../reports/runtime-init-functional-stage.json)
contains 18 passing rows: nine independently asserted modes on the pinned native
image and its then-current Go candidate. The revised release contract has 28
paired rows and a separate 128-trial Go stress artifact; a fresh formal run is
required before that expanded contract is release evidence. It covers a static dependency with immediate,
microtask, resolved-promise and static-file top-level await work; the application
then covers microtasks, static I/O, WebCrypto, data-URL fetch, fast and delayed
network fetch, scheduled and awaited timers, and `useReadSyncFileAPI`. The probe
also verifies that the private callbacks are absent from user globals.

The first exact-engine candidate lowered the state before physical static reads
settled. Its failed rows remain in
[`runtime-init-v4-functional.json`](../reports/runtime-init-v4-functional.json).
The corrected candidate uses Go image
`sha256:2d59eb88f1d7da22837c567ef0e6081839e231ea6cebf9d3c9e09fc3373bfc6f`.
The independent engine image is
`sha256:1a25b209084a42c02e71c43a6025f1f75eb6b76e2393afb1f9312f78e40930ad`;
its archive and binary hashes are in
[`engine-build-manifest.json`](../reports/engine-build-manifest.json).

This is bounded evidence for the tested continuation types. Additional Web APIs,
failed top-level awaits, inspector pauses and virtual filesystem backends remain
part of the broader lifecycle and filesystem audit.

The complete canonical gate passed all 40 stages and 60/60 performance samples
with zero response errors. The immutable
[`COMPARISON-runtime-init-v4.md`](../reports/COMPARISON-runtime-init-v4.md) and
[`archive-runtime-init-v4.json`](../reports/archive-runtime-init-v4.json) retain
the exact source, artifact and image identities.

## Current canonical rerun

The 2026-09-22 canonical gate re-ran the initialization contract on Go image
`sha256:4a9624a9524f41ef96564753036d747e7503290cdac4da688828169297b46e9f` and
the pinned native image
`sha256:4ddc035dcf37b087ff06a38e54036867e4d82ce3c70b6a0567825c878e984e06`.
All 18 historical rows passed and are recorded in
[`runtime-init-functional.json`](../reports/runtime-init-functional.json).

The pinned native image has a timing-sensitive defect in the `crypto` row: an
initial run returned `asset` after the awaited WebCrypto call where the intended
boundary is `PermissionDenied`; repeated native runs also return the intended
value. The probe preserves this raw observation as `native_variation` and keeps
the Go result strict (`PermissionDenied`). This is documented as a native-only
compatibility difference rather than evidence that the Go boundary is relaxed.
The expanded oracle also covers rejected WebCrypto promises, the intentional
native/Go rejection-microtask ordering difference, all twelve receiver brand
checks and descriptors, unhandled rejection delivery, and request-time crypto.
`runtime-init-crypto-stress.json` is accepted only with 128/128 strict Go
results, exact per-request nonces, 128 distinct module instance UUIDs, sixteen
cleaned fresh containers, and zero post-await `asset` observations. Global
probe-label inventories, container state and limits, PID samples, fatal-log
scanning, ID/name absence and label absence make interrupted-run residue or
worker reuse a hard failure.
