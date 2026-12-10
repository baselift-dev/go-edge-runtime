# Background task compatibility

Go uses an independent Deno/V8 promise resolution hook for `EdgeRuntime.waitUntil`.
It returns the exact argument. Scalars and thenables are not assimilated; their
`then` getters are not read. Real pending promises are tracked without calling
`.then`, reading `constructor`, or evaluating `Symbol.species`. The hook composes
with the engine's existing Node/context hooks. Initialization is one-time and the
pending set stays private to the bootstrap.

Unhandled rejections retain the engine's normal fatal behavior; waitUntil does
not install a rejection handler. An application can handle its own rejection. Listener-based rejection
handling still needs broader comparison. Shutdown waits for tracked
resolutions using private waiter notifications, including work added by drain
handlers; it does not call `Promise.allSettled` on user promises. Go's supervisor
still enforces the total shutdown deadline.

## Native retention defects

The pinned native v1.76.2 image has four observed retention defects: registering
an already fulfilled promise, an already rejected and handled promise, the same
pending promise twice, or a Proxy around a Promise can leave cleanup reporting
zero indefinitely after the actual work has settled. Its implementation increments
an init counter on each registration, but the resolution hook only decrements
when a Set entry is removed. A settled promise or proxy may never produce another
matching resolution event.

The Go implementation deliberately avoids this retention: a Set deduplicates
registrations, already settled promises are ignored, and Promise proxies are
ignored because they are not V8 promises. The user explicitly confirmed that
observed native defects should be fixed and compatibility differences documented.
These cases are excluded from positive native-equivalence counts.

Source baseline: `../edge-runtime/ext/runtime/js/async_hook.js`; independent
engine hook composition: Deno core 0.324.0 `01_core.js`. Diagnostic raw results:
[initial cases](../reports/wait-until-baseline.json) and
[additional cases](../reports/wait-until-extra-baseline.json). The initial Go
baseline spans two image IDs because a build completed during that diagnostic;
all rows record their actual image and both contained the same pre-fix waitUntil
implementation. The canonical probe resolves image IDs before its first case.

## Validation and remaining scope

`scripts/probe_wait_until.py` compares argument identity, side effects, ordinary
pending work, adopted promises, handled/unhandled rejection and cleanup in fresh
Docker containers. It writes equivalent cases and the four retention differences
to separate artifacts. Real-engine tests cover constructor/species side effects,
shutdown completion, one-time initialization and coexistence with concurrent
OpenTelemetry contexts. On 2026-09-14 the focused real-engine race suite passed (9.094s), and the
Docker probe passed 26/26 equivalent cases. Eight observations of the four
retention differences are separate from that pass count. The tested image is
`sha256:ac52779966e86aa81acece24f33cc04b82d47b7ac2f454d99f65f9ff01448d82`.
See [equivalent cases](../reports/wait-until-functional.json),
[retention differences](../reports/wait-until-differences.json), and
[focused race tests](../reports/wait-until-after.log).

Exhaustive cross-realm/proxy/async-hook mutation behavior and all lifecycle and
resource-limit combinations remain outside the current bounded evidence. The
full runtime parity goal remains unfinished.

## Soft retirement and hard budgets

The initial resource-retirement probe reproduced an early `beforeunload` and a
hard-budget bypass: a 3-second worker ran a background callback at 5 seconds.
Retirement now fences request reuse while asynchronous idle queries wait for
tracked promises. CPU, wall and memory monitoring continue, including while an
idle query or an early-drop callback is blocked. Hard limits terminate the
independent process directly. Early drop dispatches `beforeunload` without the
server-shutdown `drain`/`unload` sequence. A private listener installed before
application code suppresses Deno.exit's implicit unload delivery during early
drop, while retaining the engine's working native exit function.

`scripts/probe_soft_retirement.py` checks short and over-budget background work,
lifecycle event ordering and hard termination of a blocked beforeunload callback.
For the blocked-callback case only, event parity is not asserted: the native V8
interrupt path can dispatch a queued wall warning near termination; Go's signal
handler cannot execute while JavaScript remains blocked. This engine-level
notification gap remains unfinished even when the hard-budget check passes.

The first log fixture omitted user log payloads and a later overlapping probe
reused fixed container names. Those invalid attempts are retained separately as
`soft-retirement-missing-log-baseline.*`,
`soft-retirement-lifecycle-attempt.*` and
`soft-retirement-early-block-container-collision.*`. The corrected fixture
forwards log payloads, and each probe now uses a unique container name. Valid
pre-fix observations are in `soft-retirement-baseline.json`; the additional
blocked-callback baseline retains its overly strict event assertion alongside
the raw events. Later successful reports must be distinguished from these
diagnostic attempts.

The first complete worker-limits gate exposed another invalid focused result:
`core.ops.op_exit` is not a callable public op in this independent Deno build.
The attempted low-level exit threw after the beforeunload event, while the
host's preselected Shutdown reason still said EarlyDrop. The event-only probe
therefore falsely passed. Its artifact is retained as
`soft-retirement-op-exit-false-positive.json`; the failed complete gate is
`verification-worker-limits-first-failure.*`. Regression tests now require a
normal process exit for early drop, and the Docker probe rejects unhandled
exceptions. `soft-retirement-exit-status-before.log` reproduces exit status 1;
`soft-retirement-exit-status-after.log` records the corrected real-engine race
suite (15.371s). The original claimed 8/8 result for image `46e1f895...` is
invalid as evidence of clean lifecycle completion.
