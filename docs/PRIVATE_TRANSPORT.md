# Private authenticated transport

User-worker rate checks and ONNX/AI host calls now execute HTTP in a separate
Deno Worker with no application code. It shares the existing S3 transport. The
Go host owns authentication, authorization and all underlying operations; the
native Supabase runtime is not a backend.

A captured fetch function still consults public Request prototypes. The
[baseline](../reports/private-fetch-baseline.json) reproduced a user
`Request.prototype.signal` getter observing private authentication headers in
Go; native did not expose them. Only booleans were recorded, never token values.

The helper receives credentials once through a captured structured-clone call.
Authenticated Requests and their headers stay in that pristine isolate. Replies
use private shared buffers, including a second buffer for larger payloads. A
constant null notification wakes the parent event loop. Its MessageEvent is
never dispatched to EventTarget, so public constructor setters cannot acquire
the helper as the event target. A private subclass shields EventTarget's symbol
assignments during lazy construction. Request, event, messaging, map and buffer
operations needed for the bridge are captured before application import.

The helper starts on the first host call, or during initialization when S3 is
configured. Pending asynchronous calls retain its event-loop reference; idle
helpers are unreferenced. Cancellation retains the original AbortSignal reason
and aborts the actual host HTTP request. Synchronous S3 calls retain their
existing 120-second wait boundary.

The fourth staging image passed 12 paired observations for prototype hooks,
concurrent fetch, cancellation before/during requests, rate-limit enforcement,
invalid binary models and 30,000-element ONNX replies. Ten pre-listener lifecycle
observations and a real-engine cancellation/large-response race test also passed.
[The source/image manifest](../reports/private-transport-fourth-manifest.json)
fixes that evidence. The final working tree additionally restores eager startup
for configured S3 and tests EventTarget symbol hooks; its complete gate is pending.
The first three failed versions are retained, including startup property-shape
failure, a missing compiled helper module, and reply-wake/TLA regressions.

These checks do not establish complete sandbox equivalence. Main-worker control
and streaming RPCs still belong to the privileged main realm. The pre-import
resource boot handshake remains in the trusted bootstrap. Node internals,
permission combinations and complete private-isolate memory/CPU attribution
remain open. Container resource measurements include the helper; user-isolate
V8 memory measurements are not a complete budget for its separate heap.

The first canonical attempt was invalidated when an independent test overwrote
a shared ESZIP input archive. No performance was sampled. The failed gate and
collision hashes are archived in `archive-private-transport-first-failed.json`.
The gate now checks all recorded input artifacts and source hashes before each
subsequent stage. Independent tests use separate output destinations.
