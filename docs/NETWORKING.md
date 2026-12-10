# Public networking contract

Go owns both listeners and all public transport lifecycle. Independent Deno/V8
processes execute the same TypeScript fixtures as native. The native runtime is
used only in disposable comparison containers.

The pinned native image is v1.76.2, digest
`edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899`.
Source audit: native `crates/base/src/server.rs`, `cli/src/flags.rs` and
`cli/src/main.rs`. Its `tls-listener` dependency is 0.10.0; the downloaded crate
was checked against Cargo.lock SHA-256
`ce110c38c3c9b6e5cc4fe72e60feb5b327750388a10a276e3d5d7d431e3dc76c`.

| Contract | Implementation and bounded observation |
| --- | --- |
| HTTP/1.1 | Available over plain TCP and TLS. |
| HTTP/2 prior knowledge | Available over plain TCP and TLS; Go hands the preserved buffered preface to x/net/http2. |
| TLS ALPN | No advertised protocol, matching native. Ordinary ALPN clients use HTTP/1.1; clients can explicitly send an HTTP/2 preface. |
| h2c Upgrade | The tested curl Upgrade request receives native's empty HTTP/1.1 502. This does not enable h2c Upgrade negotiation. |
| Function Request.url | Native presents `http://` even when the public transport is TLS. Main and user fixtures assert this value, body, method and a request header. |
| TLS handshake timeout | Ten seconds, independently of HTTP reads. Handshakes run concurrently and a failed client does not stop admission. |
| Plaintext sent to TLS | The tested HTTP request receives TLS fatal decode_error bytes, matching rustls, instead of Go's default plaintext HTTP 400. |
| Shutdown with unfinished handshake | Listener cancellation closes it immediately. It has not become a public HTTP connection. |
| Shutdown after completed handshake | The accepted connection participates in the shared drain deadline. |
| Keepalive exit extension | Ratio 0..95 of graceful-exit-timeout. New TCP connections stop; existing connections can send requests during the extension. Empty connection sets do not consume the extension. |
| Active HTTP/2 and WebSocket | Active HTTP/2 responses drain with GOAWAY. WebSockets remain until socket closure or the total deadline. |
| First request during drain | An accepted client that has sent no request remains until the total deadline and may send its first request during that interval. |

Native waits beyond five seconds for a connection's first HTTP request. Go's
standard Server.Shutdown has a five-second StateNew heuristic, so it cannot
supply this exact behavior. The Go runtime tracks accepted socket lifetimes,
disables HTTP/1 keepalive at the extension boundary, asks the HTTP/2 server to
send GOAWAY, and waits under the total deadline. The small auxiliary http.Server
exists only to register the public x/net/http2 shutdown callback; it never
listens or handles requests. A connection-state callback covers the race between
HTTP/2 registration and beginning drain. Forced closure includes hijacked
connections, which net/http does not own after a WebSocket upgrade.

The CLI and worker/event shutdown share one deadline. SIGINT and main-worker
loss bypass graceful waiting, as covered by the existing subprocess checks.
TLS wrappers preserve the actual tls.Conn and recursively unwrap for TCP_NODELAY.

## Validation

`python3 scripts/probe_network.py` resolves native and Go image IDs once and uses
unique disposable containers, synthetic one-day TLS certificates, 2 CPU and
1 GiB per container. The 13 scenarios per runtime include a protocol scenario
with 12 individual HTTP requests and an ALPN assertion. Other scenarios cover
an empty connection set with ratio 95, TLS errors/timeouts, keepalive, an active slow response, WebSockets, unfinished
handshakes, idle accepted connections and a first request after 5.6 seconds of
drain. Raw results: `reports/network-functional.json` and its log.

Go race tests cover clear/TLS HTTP/2, TLS metadata, active-stream drain, upgraded
connections, late first requests, concurrent TLS handshake admission, socket
close, CLI ratio bounds and TCP_NODELAY through wrappers. Prototype checks were
performed outside the frozen worker-limits snapshot before integration.

Request-read and response-idle timing now has a separate 44-row Docker matrix.
It covers slow headers and request bodies, initial and keep-alive silence,
delayed response headers, and stalled response chunks for main/user workers over
cleartext and TLS. See [request timeout contracts](REQUEST_TIMEOUTS.md).

The expanded candidate probe adds 20 Docker observations in
`reports/http2-timeout-edges-functional.json`: cleartext HTTP/2 prior knowledge,
TLS transport, slow uploads, streamed response backpressure, parallel HTTP/2
reuse, and idle/long WebSocket cases for both main and user routes. All 20
observations pass on candidate image
`sha256:ce6cfd6f63c01ecd6a92520ce4fa36158469a44a3f4aaecf3206ef58be2245c2`.
The pinned native image and Go both return 502 for the known user-worker
WebSocket upgrade failure; the Go adapter now preserves that status. TLS keeps
HTTP/1.1 because neither image advertises ALPN, while cleartext prior-knowledge
requests use HTTP/2.

Earlier observations remain in `http2*-baseline.*`, `network-next-baseline.*`,
`tls-pending-baseline.*`, `tls-idle-eight-baseline.*`,
`first-request-during-drain-baseline.*` and `ws-grace-baseline.*`. These are
functional diagnostics, not throughput/latency benchmark measurements.

This does not establish exhaustive HTTP/2 frame/error/flow-control compatibility,
all TLS cipher/certificate error equivalence, WebSocket extension/subprotocol
behavior, or exact request-buffer flow-control equivalence. Those remain part of
the full-parity work. Go's full implementation goal is still unfinished.
