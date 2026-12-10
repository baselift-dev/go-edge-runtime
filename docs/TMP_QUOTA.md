# Temporary file quota corrections

The current canonical source has adopted the independently tested quota fix.
Its implementation and the native comparator intentionally have different stream behavior.
Earlier notes inferred a native disk-quota bypass from `writer.write()` resolving;
that inference was incorrect because the probe did not inspect the file size.

With a 16-byte quota, writing eight bytes followed by nine bytes produced these
results in three fresh workers per image:

| Runtime | Overflow `writer.write()` | `writer.closed` before abort | Actual file size |
| --- | --- | --- | ---: |
| Native v1.76.2 | Resolves | Rejects with quota error | 8 |
| Go options v2 | Resolves | Pending | 17 |
| Current Go source | Rejects with quota error | Rejects with quota error | 8 |

[The repeated diagnostic](../reports/tmp-stream-diagnostic-second.json) records
these as differences, not equivalent passes. The native `TmpObject` checks the
actual buffer length; its stream sink reports an error to the controller while
the in-flight write promise resolves. Go previously exposed the stock file stream
without its quota adapter. The correction routes stream writes through the same
quota guard as explicit file writes and closes the file on failure.

Native file and directory copies check cached usage but do not add the copied
bytes. The prototype retains that charge, counts files recursively for directory
copies, releases failed reservations, and checks physical usage after failure.
Two simultaneous copies cannot both spend the same remaining budget in the
covered case. Deletion restores capacity. Public stream getters preserve their
cached stream and cannot bypass the guard by calling the prototype directly.

The release gate treats concurrent copy as its own fail-closed matrix rather
than as one ordinary difference row. It runs 30 fresh-container attempts for
each runtime. Odd-numbered attempt pairs run native then Go; even-numbered pairs
run Go then native, yielding a fixed execution order of 60 trials. Every native attempt must
return exactly two copies, 24 total bytes, and `extra: true`; every Go attempt
must return exactly one copy, 16 total bytes, and `extra: false`. A timeout,
request error, malformed response, unexpected container state, restart, OOM,
cleanup failure, image or limit drift, or remaining labeled resource rejects the
gate. The gate accepts no timeout rate, including for the known native defect.

Each attempt records the immutable image ID, unique container identity,
run-scoped labels, observed CPU/memory/PID limits, readiness and functional
request timing, the exact HTTP result, post-request health/state, logs and their
SHA-256 digest, and cleanup/daemon absence. The contract recomputes all counts
and the compatibility classification from these raw records. The complete
60-trial matrix has a 900-second wall-clock limit, and the environment artifact
binds its run ID, policy, resource constants, image IDs, source hashes, and
global pre/post cleanup inventory.

One earlier formal native run timed out in concurrent copy. A subsequent fixed
image diagnostic completed 102 of 102 fresh native repetitions without another
timeout, so the release contract does not encode a timeout allowance or a
resampling path. Any native or Go timeout rejects the candidate and preserves
the failed run as evidence.

The first prototype passed 101 core comparisons, four equivalent quota controls,
16 separate native-defect/Go-fix observations, and every Go package with `-race`.
[Its manifest](../reports/tmp-quota-first-manifest.json) records that historical image.
The adopted revision also captures collection methods, actual typed-array byte
lengths, subarray slicing, string coercion and UTF-8 encoding so user prototype
changes cannot alter accounting. Image
`sha256:cadd09e57e5ab8b11ac8fcc2b386680c6dd1b590df69eceb44d6ce80708a8bab`
passed all 20 bounded native/Go observations in
[the adopted probe](../reports/tmp-quota-adopted-functional.json). The exact
canonical image
`sha256:cafaedda3241cab856aa43f3c20a36290ff2720a7f8329ff37064b85682b824e`
then passed the same 20-observation stage, 101/101 core comparisons, all-package
race tests and the complete 60-sample benchmark with zero response errors.

These corrections do not establish a universal filesystem security or disk cap.
Native/Node direct-op access, adversarial option coercion, overlapping removal
and in-flight reservations, partial-write failure accounting, aliases/symlinks,
and complete VFS behavior remain in scope. A separate native diagnostic also
found that a synchronous Deno copy after top-level await is blocked while Go
currently permits it; fixing that initialization boundary is separate work.
