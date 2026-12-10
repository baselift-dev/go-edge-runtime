# Host memory pressure

The Go service supervises independent Deno/V8 processes and also owns the ONNX
Runtime C library. Cgroup working-set pressure therefore includes Go heap pages,
glibc arenas, ONNX allocations and child processes. Retiring an idle child does
not necessarily return already-freed Go or glibc pages to the container quickly.

The second private-transport canonical gate passed 37 functional stages and its
startup comparison, then the Go container was OOM-killed in the first S3
concurrency-8 performance sample. It exited 137 with `OOMKilled=true`; the last
sample recorded 8 errors and a zero post-sample resource snapshot. The 56/60
partial samples are invalid for performance comparison. The frozen source,
completed artifact hashes and failure state are retained in
[`archive-private-transport-second-failed.json`](../reports/archive-private-transport-second-failed.json).

Under serialized cgroup pressure handling, the adopted implementation now calls
`debug.FreeOSMemory()` and glibc `malloc_trim(0)` before considering idle-worker
retirement. Host collection begins above 70% of the applicable cgroup limit,
runs at most once per second, and may bypass that interval above 90%. The cgroup
is sampled again after collection. This does not close live ONNX sessions or
change worker ownership. Platforms without glibc retain the Go collection and
use a no-op C allocator hook.

The final isolated candidate produced the following bounded evidence:

- all Go packages passed `go test -race -count=1 ./...` in 184.77 seconds;
- 101/101 paired core contracts passed with both 1 GiB containers alive;
- the canonical 30-sample Go workload order ran in one fresh 1 GiB container,
  with zero response errors, no OOM and a 712.4 MiB maximum sampled working set;
- S3 concurrency 8 completed at 304.1, 304.9 and 309.7 requests/second;
- host collection ran twice, including a 957,018,112 to 713,789,440 byte drop.

Raw evidence is in `host-memory-race-second.json`,
`host-memory-core-second.json`, `host-memory-core-environment-second.json`, and
`host-memory-stress-third.json` plus its log. These isolated runs establish the
regression and pressure behavior. They are not the final native/Go performance
comparison; that result requires a complete alternating canonical gate.

The subsequent canonical gate passed all 39 stages from 2026-09-15 03:19:16 to
03:59:55 UTC with image
`sha256:cafaedda3241cab856aa43f3c20a36290ff2720a7f8329ff37064b85682b824e`.
All 60 alternating samples completed with zero errors. The S3 concurrency-8
median was 302.4 requests/second for Go and 654.7 for native; their median sampled
working sets were 605.0 and 409.7 MiB. Both runtime containers remained running,
with `OOMKilled=false`. Five allocator releases were logged across the complete
functional and benchmark run. See the current comparison report and its frozen
host-memory-quota archive.

This is container survival policy, not native isolate-level memory equivalence.
Exact allocator fragmentation, non-glibc behavior, GPU providers, overlapping
large models, host OOM policy and long-running production capacity remain open.
