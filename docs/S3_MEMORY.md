# S3 memory accounting and large reads

The complete worker-limits gate initially failed its 50 MiB multipart case.
Native succeeded under the fixture's 150 MiB worker budget; Go's resource
supervisor cancelled the request. Fresh event-worker probes reproduced two Go
Memory exits, with both native requests succeeding. Previously the 500 ms grace
after a nominal hard resource limit could allow such requests to finish, hiding
the memory problem behind a successful HTTP response.

There were two contributing mechanisms. Process RSS includes allocator retention
and a separate private Deno S3 transport isolate. It does not equal the user
isolate's heap plus external allocations. In addition, the JavaScript S3 adapter
allocated decoded chunks, retained a full chunk list, concatenated the file, and
then copied that concatenated buffer again.

## Current implementation

Near the lower of the RSS threshold and configured warning ratio, Go
asynchronously asks the user isolate for its captured
V8 heap/external statistics over an authenticated private endpoint. Normal
periodic statistics also refresh an atomic memory sample. Actual sampled
heap-plus-external usage at or above the budget terminates the worker. Queries
run at most every 100 ms and have a 150 ms timeout, so they cannot block CPU or
wall monitoring. RSS growth above the budget for 250 ms with no fresh engine
sample retains a fallback for blocked JavaScript. Container-level memory
pressure management remains separate.

S3 reads now decode base64 directly into the caller's byte view. Whole-file reads
reuse the ContentLength already obtained by Open's HEAD request, allocate one
result buffer, and fill its slices. The private `openReadFile` response carries
this hint without an extra HEAD request; the public open contract is unchanged.
A one-byte probe checks EOF after the expected length. If the object grows,
additional chunks are appended; if it shrinks, the returned view ends at the
actual byte count. Allocation and read failures still close the handle. A
normal read no longer keeps both a complete chunk list and a complete result.

## Evidence and boundaries

The original resource cancellation is recorded in
`reports/s3-large-resource-baseline.json`. Removing only the final full-file
copy still failed (`s3-large-resource-after.json`). Memory queries plus that
change remained unstable (`s3-large-resource-engine-memory.json`). Direct
decoding returned two successful responses but workers subsequently hit Memory
(`s3-large-resource-decode.json`); those responses alone are insufficient proof.

Image `25c730a6b4a8161915936d0f94ec9bf570f5108d7bc00a4353d9d35be86535b5`
then completed two native and two Go 50 MiB requests with no worker shutdowns
during the additional observation interval. Raw events are in
`reports/s3-large-resource-preallocate.json`. The canonical
`scripts/probe_s3_memory.py` asserts both successful content and continued worker
retention, and is included in the complete gate. It uses local MinIO and the
unchanged 150 MiB budget; it is not a provider or throughput benchmark.

Real-engine tests cover memory queries across Deno.serve, legacy serveHttp and
Node HTTP, and hard termination of a blocked external allocation. Byte-adapter
tests cover empty files, stale larger/smaller size hints, allocation/read failure
cleanup and buffer-view boundaries in synchronous/asynchronous reads. The first
test harness incorrectly used public Deno.openSync instead of the adapter's
asynchronously opened handle; that failed harness log is retained separately.
Final focused logs are `engine-memory-after.log`,
`s3-preallocate-open-sync-harness.log` (including the passing runtime portion),
and `s3-preallocate-tests.log`.

This still differs from native checks at each V8 poll, GC callback and custom
ArrayBuffer allocation. Long synchronous operations, transient allocations,
malloc accounting, the blocked-engine RSS fallback, private transport memory
and Go-owned buffers require further alignment. Stale-hint tests use a controlled
transport; they do not establish all provider/concurrent-overwrite semantics.
No new performance claim follows from these functional fixes.
