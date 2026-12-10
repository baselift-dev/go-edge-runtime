# Real AWS S3 validation contract

The canonical Docker gate uses pinned MinIO and deterministic local HTTP fault
fixtures. Those checks are repeatable, but they do not establish AWS endpoint,
IAM, DNS, TLS, partition, or provider shutdown behavior. The optional
`scripts/probe_s3_aws_matrix.py` command adds that evidence without weakening
the local gate.

## Fail-closed result contract

The script has three exit classes:

- `0` and top-level `status: passed`: a real AWS temporary bucket was created,
  all real AWS and controlled-fault cases passed, every fault was followed by a
  successful recovery, and ownership-tagged cleanup proved the bucket, objects,
  and multipart uploads no longer exist.
- `1` and `status: failed`: a preflight, behavior, fault, or cleanup assertion
  failed. A cleanup failure includes the retained bucket name for manual
  recovery.
- `2` and `status: blocked`: real AWS was not authorized or its credentials or
  region were unavailable. Local-only fault evidence also remains `blocked` at
  the top level. It must never be reported as an AWS pass.

Running the script without an explicit mode performs no network or Docker
operation beyond checking the Go image and writes a blocked report. Real AWS
resource creation requires `--run-aws`. `--local-faults-only` executes the
controlled proxy cases but still exits 2 and records the real AWS section as
blocked.

## Credentials and temporary bucket safety

The host must provide AWS CLI v2 credentials through its normal provider chain.
Use `AWS_PROFILE`, or export credentials before starting the probe. The script
resolves credentials with `aws configure export-credentials`; it never writes
credential values to the JSON report. It passes them to the disposable runtime
through a mode-0600 temporary Docker env file. The probe explicitly removes
each temporary file and directory and records the removal result and subsequent
absence without reading file contents into the report. Expiring credentials must have at
least 20 minutes remaining before bucket creation. The runtime uses the exported
snapshot and does not refresh credentials during this bounded probe.

`--region` or `AWS_REGION` is mandatory. The credential must allow:

- `sts:GetCallerIdentity`;
- `s3:CreateBucket`, `s3:HeadBucket`, `s3:GetBucketLocation`;
- `s3:GetBucketTagging`, `s3:PutBucketTagging`;
- object read/write/list/copy/delete and multipart operations;
- `s3:ListBucketMultipartUploads` and `s3:AbortMultipartUpload`;
- `s3:DeleteBucket`.

The script always creates a new DNS-safe bucket. It does not accept an existing
bucket. Before any test it applies exactly these ownership tags:

```text
go-edge-runtime-aws-matrix=true
go-edge-runtime-run-id=<unique run id>
```

Cleanup rereads and requires the exact tag set before aborting multipart uploads,
deleting objects, or deleting the bucket. A missing, changed, or additional tag
causes cleanup to refuse deletion. This may intentionally leave a failed test
bucket for manual inspection rather than risk deleting an unrelated bucket.
After deletion, the script independently calls `HeadBucket`, `ListObjectsV2`,
and `ListMultipartUploads`. `HeadBucket` accepts only `404` or
`NoSuchBucket`, because AWS may omit an error body for that operation. The two
list operations accept only `NoSuchBucket`; a generic `404` or `NotFound` is
ambiguous there. Authentication, authorization, networking, and unclassified
failures are cleanup failures rather than absence evidence.

## Matrix

The real AWS section uses the Go runtime with the standard regional S3 endpoint,
virtual-host addressing, explicit static/session credentials, three standard
retry attempts, and no native Supabase runtime backend. It verifies:

- text write/read, stat, copy, recursive removal, and no residual prefix;
- a validated 6 MiB multipart write/read/removal;
- a 23-object recursive directory deletion;
- deliberate invalid credentials are rejected by the real AWS endpoint, followed
  by a fresh runtime using the original valid credentials and a successful
  write/read/copy/remove recovery;
- runtime A opens a real AWS multipart upload, queues a complete 5 MiB part, and
  keeps the handle open; the host observes the upload through AWS before sending
  SIGTERM, then runtime B reads the resulting object, validates every byte,
  removes it, and requires zero object and multipart residuals;
- final multipart-abort, object, and tagged-bucket cleanup, followed by explicit
  bucket/object/multipart absence probes.

The invalid credential value is generated for the run and only its SHA-256
fingerprint is recorded. The valid secret, invalid secret, and session token are
never written to the report. `invalid-credentials-recovery` and
`multipart-sigterm-rollover` carry `evidence_class: real_aws_observation`: they
send real requests to the regional AWS endpoint. SIGTERM is an intentional host
lifecycle action; it is not evidence of an AWS service outage.

The generated Worker configuration omits `endpointUrl` for real AWS, sets
`forcePathStyle: false`, requires an explicit region and credentials, and uses
`retryConfig.mode: standard`, `maxAttempts: 3`, zero test backoff,
`reconnectMode: reconnect_on_transient_error`, and a static exponential base.
Controlled endpoints set `endpointUrl` and `forcePathStyle: true`. Credentials
remain in the trusted main/Go host configuration and are not copied into the
User Worker `envVars`; only the temporary bucket and run prefix are exposed.

The controlled local section uses an ephemeral HTTP/TLS endpoint reachable only
for the duration of the probe. Every row carries
`evidence_class: deterministic_injection`; none is a claim that the same failure
was produced by AWS. It verifies exact three-attempt behavior for HTTP 429, HTTP
503, and TCP reset. The Go retry configuration explicitly adds status 429 because
an S3 HEAD response has no XML body from which the AWS SDK could recover a
`SlowDown` code. The matrix also verifies DNS and untrusted-TLS classification, a
bounded response under a black-holed request, and SIGTERM while a close-triggered
PutObject is blocked. The SIGTERM case requires exit code 15 within eight seconds
and rejects runtime panics.

`delete-partial-retry` is also deterministic injection. Its endpoint returns an
HTTP 200 `DeleteObjects` result containing one `Deleted` member and one per-object
`Error`. The first recursive remove must surface that error; an explicit second
remove retries the surviving object and must succeed with an empty endpoint
state. AWS does not provide a safe, deterministic way for this probe to force a
regional `DeleteObjects` partial result.

Every other injected fault is followed by a new runtime against a healthy local
endpoint and a successful S3 stat. Thus `pass: true` requires both the expected
fault and `recovery_success: true`; merely observing the failure cannot pass.

## Commands

Real AWS, including local controlled faults:

```bash
AWS_PROFILE=edge-runtime-test \
AWS_REGION=us-east-1 \
python3 scripts/probe_s3_aws_matrix.py \
  --run-aws \
  --go-image go-edge-runtime:local \
  --output reports/s3-aws-matrix.json
```

Controlled local faults only; expected exit code is 2 and top-level status is
`blocked` even when every local case passes:

```bash
python3 scripts/probe_s3_aws_matrix.py \
  --local-faults-only \
  --output /tmp/s3-aws-local-only.json
```

Credential-free safety and syntax checks:

```bash
python3 -m unittest scripts/test_probe_s3_aws_matrix.py
python3 -m py_compile \
  scripts/probe_s3_aws_matrix.py \
  scripts/test_probe_s3_aws_matrix.py
```

The report records the resolved image ID, account/role identity, region,
credential fingerprint, generated bucket, every observation, and cleanup
outcome. Each runtime case records resource limits, observed CPU/memory/PID/I/O
values, lifecycle state, and hashed names of any `go-edge-s3-part-*` staging
files visible through the container writable layer. Every runtime receives a
private temporary diagnostics directory mounted at `/diagnostics`; the probe
sets `EDGE_RUNTIME_DIAGNOSTICS_FILE=/diagnostics/host.json` and a 100 ms
interval. Missing or unreadable diagnostics fail the case.

`resource_check` is a hard pass condition at before, after, and after-stop
snapshots. Relative to the before value, goroutines may grow by at most
`max(50, before*0.50)`, open FDs by `max(32, before*0.25)`, and OS threads by
`max(16, before*0.50)`. All three snapshots must show zero S3 staging temporary
files. Credential recovery records `fault_resource_check` plus the recovery
check; multipart rollover records `runtime_a_resource_check` plus runtime B's
recovery check. A candidate image predating the host diagnostics contract fails
closed rather than silently omitting resource evidence.

The top-level `temporary_resources` section records file counts, byte counts, and mode-0600
counts before setup, after cases, and after explicit per-entry cleanup; it
must end with `exists: false`. No temporary file contents are read into the
report. The report does not record access keys, secret keys, session tokens, or
multipart upload IDs. Treat the account and role ARN as operational metadata
when publishing reports.

The top-level `cleanup` section is also a hard gate. Its `inventory` covers
every run-scoped Docker runtime, in-process fault endpoint, temporary file and
directory, and the tagged S3 bucket. Container rows record stop and removal
return codes, an explicit post-remove not-found inspect, and process absence.
Fault endpoint rows record server shutdown/close, thread join, and socket
closure. Temporary rows identify credential-bearing env files, their pre-delete
mode and size, the unlink/rmdir result, and post-delete absence. The S3 bucket
row binds the delete return code to the existing independent bucket, object,
and multipart absence probes. A missing or mutated proof makes
`cleanup.pass` false, the top-level status failed, and the script exit 1 even
when every functional case passed.
