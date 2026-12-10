# Request timeout contract

The Go host implements the pinned native runtime's request-read and worker
response-idle phases. This boundary was audited against
`crates/base/src/server.rs`, `crates/base/src/timeout.rs`,
`crates/base/src/worker/worker_surface_creation.rs`, and the slowloris/idle tests
in `crates/base/tests/integration_tests.rs`.

`--request-read-timeout` applies while a connection waits for its initial HTTP
request head. Once the request reaches the handler, slow request-body chunks do
not consume that deadline. Go clears the `net/http` read deadline at
`StateActive`; this fixes the former behavior where a 700 ms streamed upload was
cancelled under a 200 ms header deadline. When a connection becomes idle again,
Go reapplies the deadline for the next request head.

Main and user response-idle deadlines cover two phases. A response that does
not produce headers receives 504. Native's public main-worker response has an
empty body, while a user-worker timeout reaches main code as
`WorkerRequestIdleTimeout`. Once response headers exist, the deadline resets on
each body chunk. A stalled stream ends cleanly with the bytes already sent,
including an empty body when its first chunk misses the deadline.

`--request-buffer-size` defaults to 16384 and configures the Go transports that
forward requests to main and user workers. Native uses the value as the capacity
of an in-memory duplex stream; Go uses HTTP read/write buffers, so matching flag
acceptance does not prove identical byte-level backpressure. The value zero
deadlocks the pinned native runtime's first request. Go keeps serving with its
transport default and records this as a native-defect/Go-fix difference.

## Docker evidence

`python3 scripts/probe_request_timeouts.py` starts disposable native and Go
containers with 2 CPUs, 1 GiB memory and 256 PIDs. A synthetic certificate is
used for the TLS half. With 200 ms deadlines, the 44 observations cover:

- completed requests whose handler exceeds the read deadline;
- request bodies whose chunks arrive 350 ms apart;
- initial silence and partial request headers;
- three idle keep-alive repetitions per transport;
- delayed response headers and response streams stalled before or after their
  first chunk;
- both main and user workers over cleartext and TLS.

Forty observations are equivalent. Four rows retain the repeated keep-alive
difference: native serves another request after the deadline, while Go closes
the idle connection. This follows the user's selected defect policy and is not
included in the equivalent count. Raw results and identities are in
`reports/request-timeouts-functional.json` and
`reports/request-timeouts-environment.json`.

The matrix does not cover every timeout interleaving, HTTP/2 multiplexing,
WebSocket inactivity, kernel-buffer saturation or exact native duplex
backpressure. Full native parity remains unfinished.
