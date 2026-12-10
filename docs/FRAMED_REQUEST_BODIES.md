# Framed request bodies

With `GO_EDGE_EXPERIMENTAL_FRAMED_TRANSPORT`, `worker.fetch()` sends a request
body larger than 64 KiB from the main worker to the host as body frames after
the request metadata. The host used to receive every frame before it opened the
request to the user worker, so a 1 MiB upload crossed the main→host hop and the
host→worker hop one after the other.

The host now forwards the body while the frames arrive:

- **Receiving**: one goroutine reads the frames as they arrive and keeps the
  chunks until the request is done, the same 32 MiB bound as before. It never
  waits for the forward. The engine writes the whole body before it reads the
  response, so a forward stalled by a worker that has already answered must not
  stop the drain. The next request frame is read only after the body's end frame.
- **Retry**: the kept chunks let the transport rewind the body when it retries a
  stale pooled connection that wrote nothing.
- **Length**: native applies the declared `Content-Length` to the forwarded
  body, measured against the native runtime:

  | Main worker sends | User worker receives |
  |---|---|
  | `Content-Length` equal to the body | the body with that length |
  | `Content-Length` shorter than the body | the first `Content-Length` bytes |
  | `Content-Length` longer than the body | nothing; `worker.fetch()` throws `InvalidWorkerResponse: user body write aborted: early end, expected N more bytes` |
  | no `Content-Length` | the body, chunked |

  The host follows the same rules, for inline (≤ 64 KiB) and streamed bodies.
  Before, it always forwarded the received length, which differed from native
  in every row except the first. A malformed or repeated `Content-Length` keeps
  the received length.

Finite response bodies (a known length, not a streaming media type) are read
from the worker with a 256 KiB buffer instead of 32 KiB. A read returns only
what the worker has already sent, so this merges waiting bytes into fewer
frames without holding back data. Each frame costs the engine two socket reads,
a buffer and a stream chunk.

Tests: `internal/runtime/framed_stream_test.go`.
