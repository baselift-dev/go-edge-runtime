# Worker option conversion

The public JavaScript boundary follows the pinned native serde_v8 conversion
before sending a strict private JSON request to Go. The native source pins the
Supabase deno_core fork at `59ed635ef9f7c00cd13e9e08ca532394c949076a`.

Implemented and compared cases include known-field projection, default fields,
missing service paths, primitive and boxed strings, true-only boolean coercion,
environment tuples and indexed objects, and u64 resource limits. Unknown fields
and top-level `toJSON` are ignored. Environment/static arrays are encoded without
calling array or tuple `toJSON`. Required undefined fields report TypeError.

Number-to-u64 conversion truncates and saturates, matching Rust float casts:
negative numbers and NaN become zero; Infinity becomes the maximum u64. BigInt
conversion wraps to 64 bits. The private protocol writes exact decimal JSON
tokens, so it does not lose u64 precision through JavaScript Number conversion.
Go stores large wall deadlines as `time.Time`, avoiding `time.Duration` and
`UnixNano` overflow. Resource differences use subtraction and saturating products.

## Executed evidence

`scripts/probe_worker_options.py` runs each case in a fresh pinned native/Go
Docker container. Image `82d0e9edb8d712f3cae212f91db745aa2dd1a905f688f902b907547b3f83704a`
passed 56/56 equivalent observations on 2026-09-14. The baseline and final
artifacts are `reports/worker-options*-baseline.json`,
`reports/worker-options-functional.json`, and
`reports/worker-options-differences.json`. Later full gates retain their actual
image identities independently. No benchmark applies to this focused image.

Real-engine regression tests reproduce the old failure at a valid
9,000,000,000,000 ms wall budget under per-worker and per-request policies. Both
failed before the deadline fix and passed afterward across multiple supervisor
ticks and requests. Logs are `large-limits-before.log`, `large-limits-after.log`,
and `large-limits-alerts.log` in reports.

## Native defect and unfinished contracts

The native per-worker CPU supervisor converts u64 budgets to i64. The maximum
u64 CPU budget consequently becomes negative and terminates a worker immediately.
Go keeps the unsigned budget valid. Two observations of this difference are
recorded separately and excluded from the 56 equivalent observations. This follows
the user's explicit decision to fix confirmed native defects and record the
compatibility differences.

Temporary filesystem, permission, telemetry and trace-rule options now project
known nested fields before crossing the private protocol. Unknown getters and
toJSON are not invoked; each known getter is read once. Strings, true-only
booleans, nullable options, sequence elements, unit enums and u32/u64 conversion
follow their declared native types. The former telemetry pre-validator was
removed because it rejected native boolean coercion and read fields twice.

Temporary quotas retain exact u64 JSON numbers in Go and cross into the engine
as private decimal strings. BigInt accounting preserves the limit without
rounding through Number. Undefined/null quotas use the default; negative Number
quotas become zero at the public conversion boundary. Public BigInt replacement
cannot bypass accounting. The existing 128-character random-name bound remains
an additional Go restriction.

The staged oracle passed 64/64 observations, including actual quota writes, and
six namespace-isolation observations. The preceding revision passed every Go
package with the race detector and 17 Go telemetry checks. A subsequent null
quota defect was fixed and its focused runtime race regression passed (14.037s).
[nested-options-stage-manifest.json](../reports/nested-options-stage-manifest.json)
separates these exact versions and retains failed diagnostics. The expanded
canonical options v2 gate subsequently passed all package race tests and these
checks; see [the archived gate](../reports/verification-options-v2.json).

S3 configuration now projects credentials and retry structures with native field
requirements and enum/type conversion. Go preserves exact JSON integers. The
S3 staging snapshot passed 44 admission/conversion observations, four controlled
retry observations, 17 MinIO contracts and every Go package with `-race`.
[s3-options-stage-manifest.json](../reports/s3-options-stage-manifest.json)
records source/image hashes and the preceding failed baseline. The retry adapter
saturates intervals beyond Go's duration range instead of overflowing into
immediate retries; exact multi-century retry timing remains a limitation.

Context conversion uses own enumerable string properties and genuine Map entries,
skips undefined object values, preserves null Map values, and does not invoke
toJSON. Unknown values are also traversed. Nested BigInt and byte values receive
the native TypeError; context is a JSON map, so byte buffers are not accepted as
nested JSON values. A 44-observation Docker probe verifies conversion and actual
trace/mock API effects. Cyclic values and symbols are rejected safely; native
panic behavior, throwing getters and all proxy effects are not reproduced or
claimed equivalent.

Trace rate windows retain seconds without a time.Duration overflow. Actual
outbound-request checks cover 9,223,372,037-second, 60-second, zero and one-second
windows. Denials expose the native maximum retryAfterMs of 4,294,967,294. The
long-window test proves budget retention and the public retry cap, not waiting
centuries. Deadlines beyond time.Time's representable range saturate; native
Instant overflow behavior is not reproduced.

The first complete worker-api gate stopped because one native resource case
returned empty 503 instead of cancellation JSON, while Go returned the expected
500. Its source and completed checks are preserved in
[archive-worker-api-first-failed.json](../reports/archive-worker-api-first-failed.json).
The expanded canonical options v2 gate passed on 2026-09-14, including 64 nested,
44 S3, four retry, 44 context and eight rate-window observations. Additional typed maps, prototype
effects, error type representations, buffer variants, nullable static patterns
and memory-flag boundaries remain unfinished. This adapter is not a complete
serde_v8 implementation. See [resource timing and allocator boundaries](RESOURCES.md).
