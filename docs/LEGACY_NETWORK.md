# Legacy HTTP connection boundary

Go now returns opaque `Listener`, `TcpConn` and `HttpConn` facades from
`Deno.listen` and `Deno.serveHttp`. Their addresses match the pinned native
virtual listener: local 0.0.0.0:9999 and remote 0.0.0.0:8888. Zero-length reads
return zero; TCP socket options report BadResource. HTTP iteration preserves
sanitized request URLs and headers, response streams and WebSocket upgrades.

The former Go implementation returned a real TCP connection, allowing a function
using raw reads to observe private authentication headers. The bounded
[baseline](../reports/legacy-connection-baseline.json) records only a boolean.
The new facade retains the real resource and its identifier in private closures;
constructors cannot be used to forge handles, and calling the public HTTP
prototype directly still returns sanitized requests.

Native raw I/O panics in its virtual duplex resource. Go rejects raw reads,
writes, shutdown and stream getters with NotSupported. The user explicitly chose
to fix confirmed native defects and document differences; this rejection is
separate hardening evidence, not an equivalent native pass.

The adopted fixture passed 12 paired observations and one separate Go hardening
observation in [the combined probe](../reports/legacy-network-adopted-functional.json).
[Stage manifest](../reports/legacy-connection-stage-manifest.json) records the
implementation, image, all-package race tests and preceding failed diagnostics.
The combined probe used image `fb028890752d54cfbd3a368340403ca3060dda735ca74de7bfee0dd799befa5a`.
Full canonical verification including the later private transport change is pending.

A direct chunked request-body echo also reproduced native truncation three times:
native returned `abc`, while Go returned the full `abcdef`. See
[repeat evidence](../reports/legacy-connection-echo-repeat.json). The positive
upload test consumes the complete request body before responding. Native
truncation and raw-I/O crashes are retained outside equivalent counts.

This does not establish complete connection/permission equivalence. Public
HttpConn IDs are opaque synthetic numbers. All-network-denied operation,
additional close/ref/unref/abort behavior, Node raw sockets and Deno.serve's
public server lifecycle remain part of the unfinished scope.
