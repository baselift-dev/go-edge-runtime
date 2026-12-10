# Runtime namespace contracts

The bootstrap removes the stock Deno `internal` key and its symbol property
before importing application code. Trusted adapters capture the limited engine
primitives they need while their modules initialize. Neither direct access nor
enumerating Deno's symbols recovers the raw core namespace. This follows native
Supabase's Deno namespace in the pinned v1.76.2 image.

`EdgeRuntime` and `Supabase` are configurable, non-enumerable global accessors
with getters and no setters. Each getter returns the same object. Strict-mode
assignment throws TypeError; contained object properties remain writable.
`Deno` is an enumerable, configurable, non-writable global data property.
Event-worker `TRACING_ENABLED` and `METRICS_ENABLED` are writable data properties
on EdgeRuntime, initialized from the runtime's telemetry settings.

`core-isolation-v3-baseline.json` records the former exposed Deno namespace.
`namespace-accessor-baseline.json` records the former writable EdgeRuntime and
Supabase globals and getter-only event flags. The core isolation staging suite
passed six role comparisons and all Go package race tests. The final nested
options image repeats all six core checks. These snapshots and image hashes are
in `core-isolation-stage-manifest.json` and `nested-options-stage-manifest.json`.

The current working tree also corrects the public descriptors. The first complete
worker-api gate passed all 6 namespace accessor checks, then stopped on a native
resource-response race. The expanded options v2 complete gate subsequently passed
both six-observation suites and all package race tests.
[Archived evidence](../reports/verification-options-v2.json) fixes the tested
source and image. `scripts/probe_core_isolation.py` and
`scripts/probe_namespace_accessors.py` check main, user and event workers both
at module boot and during a request/event. The descriptor fixture restores each
property after attempting assignment; it does not print capabilities or secrets.

These checks cover the named interfaces. Complete permission combinations,
Node internal-module boundaries and adversarial module graphs remain part of
[the unfinished full-parity scope](COMPATIBILITY.md).
