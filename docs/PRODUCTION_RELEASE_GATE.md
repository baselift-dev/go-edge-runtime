# Production release gate

The production gate is stricter than the bounded native-parity comparison. A
release candidate passes only when one immutable Go image completes all four
evidence groups below without source or image drift.

## Required evidence

1. **Canonical parity gate.** All Go/race, native comparison, CLI, lifecycle,
   module, resource, HTTP/2/WebSocket and S3 boundary stages must run under one
   verification manifest. Every report records the resolved image ID and source
   hashes. A report from an older image is historical evidence only.
2. **Untrusted-tenant isolation.** The candidate must start with
   `loopback-policy=required`. Tests must reject cross-tenant/control-plane,
   non-public loopback, host, metadata, IPv4, IPv6, mapped IPv6, redirect and DNS
   rebinding paths while retaining authenticated control traffic and configured
   public ports. Missing kernel enforcement is a startup failure. Cleanup binds
   the exact nine container and four network names derived from the run ID,
   accepts only name-bound typed Docker inspect absence responses, and performs
   a fresh label-filtered Docker inventory plus resolver-path check when the
   release gate validates the reports.
3. **Real AWS S3 matrix.** A disposable, uniquely named bucket must cover normal
   I/O, multipart and batch deletion plus throttling, 5xx, connection reset,
   DNS/TLS interruption, credential changes, shutdown and recovery. Cleanup must
   prove that the bucket, multipart uploads, temporary files and test objects are
   absent. Missing credentials or permissions is not a pass.
4. **24-hour mixed soak.** The final image runs HTTP/1.1, HTTP/2 connection reuse,
   WebSockets, slow uploads, streamed response backpressure, S3, waitUntil,
   ONNX, forced worker creation/cleanup and blue/green replacement concurrently.
   A run shorter than 24 hours is labelled `diagnostic_passed`, never `passed`.

The 52-stage core gate includes a fail-closed WebCrypto initialization race
gate. Besides the paired runtime-init matrix, the exact Go image must complete
128 `/crypto` trials in sixteen fresh containers, eight trials per container,
under 2 CPUs, 1 GiB memory, a 256-PID limit, and required loopback policy. Every
trial must retain synchronous init access between call and await, then return
`PermissionDenied` after fulfillment. Each request carries an exact unique nonce
and must return a distinct module-instance UUID, proving 128 independent module
initializations rather than repeated responses from reused workers. Batches are
strictly ordered and non-overlapping. The report binds the immutable image,
container ID/name/labels, mount, port, init setting, limits, running state, OOM
state, restart count, PID and PID high-water. It scans logs for fatal runtime
signals and proves cleanup by ID, name and the stable global probe label. Any
`asset` after await, incomplete trial, reused nonce or instance, resource-limit
drift, mutable image reference, unexpected log, failed removal, initial residue
or final residue rejects the release. Fresh batches keep PID exhaustion from
being misclassified as a WebCrypto result.

The gate must finish with immutable report hashes, reproduction commands, known
risks and an explicit production admission result. A skipped required stage,
unexpected log error, source mutation, image mutation, OOM, restart, lost
waitUntil task, failed rollout, corrupt S3 object or unbounded resource trend
fails the candidate.

The source snapshot is a canonical inventory, not only a list of content
hashes. It binds the workspace root and every selected ancestor directory,
regular file and symbolic link by lexical path, object kind and permission mode;
regular files additionally bind their byte hash, and links bind both their
encoded target hash and link-record hash. The finalizer rebuilds the same
inventory independently and archives those exact types and modes. Offline,
primary-WORM, cleanup-sidecar and cleanup-WORM validation all reject a missing,
changed or internally inconsistent inventory. `source_sha256` remains a derived
content-hash view for consumers, while `source_snapshot_sha256` commits to the
complete structured inventory.

The pinned native lifecycle oracle has one upstream-defined nondeterministic
CPU-limit response. Native may return either the exact structured
`500 WorkerRequestCancelled`, or an empty `503` only when
`x-served-by: base/server` and the matching connection-aborted log are present.
The report records the latter as a native compatibility difference. The Go
candidate remains bound to the structured 500; arbitrary native or Go 5xx
responses are rejected.

Pinned native v1.76.2 also treats a zero cleanup timeout as an ACK wait, not as
cancellation of the already queued retirement. A native `count=0` may therefore
be followed by one immediate create that still observes the old worker. The
cleanup oracle accepts that branch only when an exact early-termination marker
appears within three seconds and an identity check made after that marker proves
the old worker is no longer reused. `count=1` still requires immediate
replacement. Go always requires immediate replacement, and every accepted
native branch records whether this narrow compatibility difference occurred.

An approved manifest is machine-scoped as
`controlled_staging_small_canary` on Linux with the fixed Docker topology. It
does not assert universal native parity or unrestricted multi-tenant production
readiness. The manifest carries deployment preconditions requiring the target
network-policy boundary and tenant-route/control-plane authentication to be
rerun. It also requires immutable, versioned service revisions and a distinct
canonical `servicePath` for every tenant/configuration identity, because
native-compatible pools reuse workers by path and a reused worker retains its
creation options. The manifest also records the
bounded AWS injection plus real-recovery model, the
absence of capacity and tail-latency SLO proof, and the remaining exhaustive
HTTP/2/WebSocket and npm/BYONM/workspace/ESZIP edge matrices.

## Unified production manifest

Validate existing evidence without starting workloads or making AWS requests:

```bash
scripts/release_python.sh scripts/production_release_gate.py check \
  --aws-region us-east-1 \
  --aws-profile=default \
  --expected-account-id 123456789012 \
  --expected-principal-prefix \
    arn:aws:sts::123456789012:assumed-role/edge-runtime-release/
```

By default this writes `reports/production-release-check.json`; it never
overwrites the `reports/production-release.json` journal created by `run`.
The check reads the run journal named by `--run-manifest` (the default is
`reports/production-release.json`) and records its exact path, raw-file SHA-256,
and `run_id`. It revalidates the same input paths and hashes, source snapshot,
candidate image, AWS identity/profile, artifacts, scope, and reproduction
commands. The run file is reread before the result is written, so a concurrent
change fails the check. An explicit check `--output` is valid only when the
preceding run named that same path with `--check-output`; this prevents a check
from being paired with an unrelated run. Its status is `passed`
only when the schema-v2 core manifest contains the exact 52-stage contract and
the isolation, real-AWS and qualifying soak reports are complete, chronological
and use the same content-addressed Go image. Missing reports, `blocked`,
`diagnostic_passed`, stale source hashes, moved image references and modified
artifacts produce `status: failed` and `admission: rejected`.

`check` is independent of `run`, but it is not an offline-only operation. It
re-inspects the live MinIO support container, its pinned image, start/restart
state, and its Docker network, then compares them with the soak environment.
The support launch contract also binds Docker init, command, CPU/memory/PID
limits, the sole network attachment, and the single API port published on
`127.0.0.1`. Its entrypoint, working directory, and user must equal the pinned
image defaults. The container environment must equal the complete image-default
environment plus exactly the two MinIO credential overrides; the gate compares
a canonical SHA-256 over sorted name/value pairs as well as separate credential
hashes, without placing credential values in the report. Initial, final, and
independent live inspections must agree exactly.

Run `check` immediately after `run` while that exact MinIO container and network
still exist. Stopping Compose, removing MinIO, or deleting the parity network
before `check` makes the release fail closed.

Run the entire sequence with an explicitly authorized AWS test account and
region:

```bash
scripts/release_python.sh scripts/production_release_gate.py run \
  --aws-region us-east-1 \
  --aws-profile=default \
  --expected-account-id 123456789012 \
  --expected-principal-prefix \
    arn:aws:sts::123456789012:assumed-role/edge-runtime-release/
```

The `release_python.sh` path is a checked-in, `CGO_ENABLED=0` static Go ELF,
so the kernel does not enter a dynamic loader before the launcher can clear its
environment. Its first application action is `Clearenv`; it derives the Docker
socket only from validated arguments, resolves the account from the effective
UID and a stable root-owned `/etc/passwd`, then executes the root-owned
`/usr/bin/python3` with `-S -B -s -X pycache_prefix=/dev/null`. Host
attestation rejects a launcher with `PT_INTERP`, `PT_DYNAMIC`, or `DT_NEEDED`,
requires the ELF machine to match the current Go architecture, and rebuilds
`release_python_launcher.go` in an isolated temporary cache with
`-trimpath -buildvcs=false -ldflags=-buildid=`; the rebuilt bytes must equal the
checked-in executable. The launcher supplies an exact environment allowlist,
the live Unix Docker socket, `/usr/share/empty` as Docker config and home, and
fixed AWS CA/endpoint policy. Consequently, formal AWS selectors and identity
policy are command-line arguments; ambient `AWS_REGION`, `AWS_PROFILE`,
credential, endpoint, proxy, Python, Docker, Compose, loader, and XDG variables
are not inputs to a release. The run/check manifests bind the launcher binary,
its Go source and reproducible-build attestation, Python, Bash, `env`, Docker
CLI, Compose plugin, AWS CLI, CA bundle, required host tools, Docker socket and
daemon identity. Docker builds also bind the root-owned Buildx plugin at
`/usr/libexec/docker/cli-plugins/docker-buildx`, including its resolved file
identity, SHA-256, unique `docker info` plugin record and reported version.

`HOME` and `DOCKER_CONFIG` remain the root-owned, empty, read-only
`/usr/share/empty`; they are never made writable for Buildx. After acquiring the
release lifecycle lock, `run` atomically creates one deterministic, run-ID-bound
`0700` directory below `reports/` and injects it only into the core command as
`BUILDX_CONFIG`, with `BUILDX_BUILDER=default`. Any pre-existing path is rejected
without adoption or deletion. The gate keeps an open no-follow directory
descriptor through the build, verifies the pathname and inode before and after
the command, requires the initial directory to be empty, and rejects links,
sockets, devices, foreign owners, group/world-writable nodes, oversized state or
changes during capture. The command journal records the directory identity and
a bounded, per-file final hash inventory. A source-bound helper executes exact
`buildx version` and `buildx inspect default` commands through the attested
Docker CLI, strictly parses the running `default`/`docker` builder and node, and
records the plugin version and commit, byte-for-byte version stdout/stderr and
their separate hashes, inspect output and hashes, and the canonical plugin
executable identity, stable byte size and SHA-256 in
`reports/buildx-inspect.json` schema v2. Version stderr must be empty.
Buildx may emit one exact `Last Activity: YYYY-MM-DD HH:MM:SS +0000 UTC`
header line after the driver once the builder has been used (with one space or
one tab after the colon); the parser accepts that state-dependent line only in
its fixed position and still rejects every other header variation.
record is a required `setup` artifact and is cross-bound to the run-ID-derived
config path and the exact `docker.buildx_plugin` host-runtime identity. The gate
and independent finalizer separately reopen the fixed non-symlink plugin path
and match its metadata, size and content hash; both also require the recorded
inspection timestamps to fall inside the core command window.
The final inventory requires Buildx's empty `.lock`, its state directories and
the nonempty `activity/default` build-activity record; random node IDs, refs,
timestamps and local context paths are hash-bound without assuming fixed values.
The directory is retained until the independent check. While holding the same
lifecycle lock, `check` reopens it relative to the
held `reports/` descriptor with `O_NOFOLLOW`, requires the recorded directory
identity, and recomputes the full inventory. That observation and the hash of the
run's Buildx record are stored in the check manifest; the independent finalizer
validates their exact relationship. Later runs derive a different path. The live
directory is supporting state after that check; the hash-bound check manifest is
the authoritative audit evidence. A process already running as the release UID
and holding Docker socket access is outside this host trust boundary; formal
release runs therefore require a dedicated release account or an otherwise
exclusive host.

`scripts/build_engine.sh` independently enforces the fixed executable `PATH`,
Docker endpoint, domain-separated run-ID path hash, ownership, `0700` mode,
empty initial state and Buildx/BuildKit environment allowlist before doing any
build or network work.

`run` executes `scripts/verify.sh` with `RUN_BENCHMARK=1` and the bound Buildx
state variables, resolves the resulting Go
image ID, then runs Python compilation and every `scripts/test_*.py` contract
module before starting isolation, AWS, or soak. It passes the exact `sha256:`
ID to the isolation and real-AWS probes. After AWS passes, it performs the
fixed capacity-preparation step described below and then runs the production
soak for 24 hours. It records every command's exact argument vector, working directory,
environment override, entrypoint path/hash/size/mtime, start/end time, source
snapshot, image identity and evidence-file hash. The independent check and
finalizer recompute that seven-command journal rather than trusting command names
or exit codes alone. The real-AWS step creates and deletes its uniquely
tagged temporary bucket as described below.

The run output is atomically replaced with a unique `run_id`, `status: running`
and `admission: rejected` before the first long command. A failed command,
`SIGINT`, `SIGTERM`, `SIGHUP`, or `SIGQUIT` finalizes that journal as rejected
where the process can
still write it, so an approved result from an older run cannot survive a new
attempt. The soak report follows the same rule: pending, running, successful,
failed, and interrupted terminal transitions use atomic replacement, and an
execution error discovered after cleanup/finalization rewrites the persisted
result to failed. The first persisted workload or resource error closes new
admission and wakes the executor immediately; already admitted requests drain
and the normal evidence, bucket, container and volume cleanup still runs. A
finalization failure is checkpointed with a failed
finalization record; a previously cached successful finalization cannot mask a
later terminal error. Abrupt host loss or `SIGKILL`, where the process cannot
write, remains distinguishable from a completed terminal record and can never
qualify. A qualifying report must show one and only one completed finalization,
`result: true`, with ordered report-start, finalization-start, report-finish,
finalization-finish, and final-update timestamps. `run` requires profile
`default`, a 12-digit expected account, and a nonempty assumed-role principal
prefix ending in `/`. Supply it through `--expected-principal-prefix`; the
formal launcher deliberately discards ambient selector variables. Regex-only
identity policy and a non-default
profile are rejected because the archived selector policy must also be accepted
by both WORM publishers and the cleanup sidecar. The AWS report region, STS
account and caller ARN must match those independently supplied values before
the 24-hour soak starts.

Immediately after the AWS report is validated and immediately before soak, the
gate runs one fixed Compose command that stops only the `go` and `native`
services in project `go-edge-parity`. It does not use `down`, remove orphans, or
name any unrelated container. Both services must be running before the step and
exited afterward with the same container ID, image ID, Compose labels, and zero
restart count. The gate inspects the pinned MinIO support container and network
before and after the stop and requires the complete normalized evidence to be
identical, running, and attached to the same network. This evidence is stored in
the command journal and independently recomputed by `check`. The step releases
the parity services' host memory so the 4.5 GiB launch admission is meaningful;
it deliberately preserves MinIO and the parity network required by soak and the
later independent check.

The core image record keeps the registry digest in `images.s3.ref` for source
provenance, while the formal build boundary exports the immutable `images.s3.id`
to Compose. Docker therefore records that ID in the support container's
`Config.Image`. Capacity, soak, check, and finalizer validation require
`support.image.configured_ref == images.s3.id` and independently require the
same image ID and repo digests as the core record; a mutable tag or a registry
reference in the live container is not accepted.

The capacity evidence records `before_observed_at` only after every pre-command
inspection, `after_observed_at` only after every post-command inspection, and
`recorded_at` after the normalized evidence is built and validated. The formal
journal requires before-observation <= command start <= command finish <=
after-observation <= record <= soak start. The pre-observation may lead command
start by at most 30 seconds, post-observation may follow command finish by at
most 120 seconds, and recording may follow post-observation by at most 30
seconds. Soak must start no more than 30 seconds after that record. Missing,
stale, future, or reversed capacity timestamps reject the release.

The journaled capacity command has this fixed token sequence, with
`$PROJECT_ROOT` expanded to the gate's canonical repository root:

```bash
/usr/bin/docker --host unix:///var/run/docker.sock \
  --config /usr/share/empty compose --ansi never --env-file /dev/null \
  --project-directory "$PROJECT_ROOT" \
  -f "$PROJECT_ROOT/compose.yaml" \
  -p go-edge-parity --profile s3 stop --timeout 30 go native
```

Credential-free contract tests:

```bash
scripts/release_python.sh -m unittest scripts.test_production_release_gate
scripts/release_python.sh -m unittest scripts.test_release_soak
scripts/release_python.sh -m unittest scripts.test_offline_release_smoke
scripts/release_python.sh -m unittest scripts.test_release_cleanup_sidecar
scripts/release_python.sh -m unittest scripts.test_cleanup_worm_bundle
scripts/release_python.sh -m unittest scripts.test_publish_cleanup_worm
scripts/release_python.sh -m unittest scripts.test_release_worm_bundle
scripts/release_python.sh -m unittest scripts.test_publish_release_worm
scripts/release_python.sh -m unittest scripts.test_finalize_production_release
scripts/release_python.sh -m unittest scripts.test_release_host_runtime
scripts/release_python.sh - <<'PY'
from pathlib import Path
for path in sorted(Path("scripts").glob("*.py")):
    compile(path.read_bytes(), str(path), "exec")
PY
```

The orchestrated preflight discovers all top-level `scripts/test_*.py` modules
in sorted order, including the final release finalizer tests, and compiles the
release gate, artifact contract, isolation, AWS, soak, finalizer, offline smoke,
cleanup sidecar, and all discovered test modules.

## Formal release, archive, and cleanup order

The formal procedure is a single ordered transaction. Do not clean up MinIO,
the Compose project, its network, or any image between these steps:

1. Run `production_release_gate.py run` with the independently supplied AWS
   account, principal, and region policy. Require exit code 0, `status: passed`,
   and `admission: approved` in `reports/production-release.json`.
2. Run a separate `production_release_gate.py check` with the same expected AWS
   identity and AWS profile. This must happen while the soak's MinIO container and network are
   live. Require exit code 0, `status: passed`, and `admission: approved` in
   `reports/production-release-check.json`.
3. Complete the mandatory release documents below from the final run/check
   pair. Document creation must not change canonical source inputs.
4. Run `finalize_production_release.py`. It validates the run/check chronology
   and identity, copies every hash-bound report, archives the canonical source,
   and saves all candidate/support/builder images by content ID.
5. From inside the completed archive, run `sha256sum -c SHA256SUMS`. Compute the
   SHA-256 of the `SHA256SUMS` file itself and send that digest to the offline
   verifier over an independent authenticated channel.
6. Start a separate empty `dockerd` in a network namespace with no external
   interfaces. Run `offline_release_smoke.py` with the independently received
   `SHA256SUMS` digest and the exact isolated Docker socket. Require its exit
   code 0, `status: passed`, `pass: true`, and complete container-cleanup proof.
7. Run `publish_release_worm.py` to build one deterministic, recoverable PAX
   bundle from the finalized archive and exact offline report and upload that
   bundle as an exact S3 version under Object Lock `COMPLIANCE`. Require its
   online account, bucket, region, versioning, Object Lock, checksum, metadata,
   exact-version HEAD, and retention checks to pass, then retain its v3 receipt
   and durable publish intent.
8. Run `release_cleanup_sidecar.py`. It independently repeats those bindings
   and validates exact live Compose ownership before it is allowed to stop and
   remove only the captured full container IDs, captured full network ID, and
   captured volume names. Require its exit code 0, `status: passed`, `pass:
   true`, and exact post-remove absence.
9. Run `publish_cleanup_worm.py` against the completed sidecar, exact v3 primary
   receipt, durable primary publish intent, and absence-bound bucket creation
   intent. Require a v1 cleanup receipt for one exact S3 version under Object
   Lock `COMPLIANCE`, complete online checksum/metadata/retention verification,
   and a durable cleanup publish intent. The primary release archive remains
   unchanged.

Steps 6 through 9 are strict admission boundaries. Cleanup is forbidden unless
the formal `run`, independent `check`, finalizer, primary checksum verification,
offline smoke, and external receipt have all passed for the same run and
candidate. A diagnostic or failed artifact cannot be promoted by continuing
with a later step.

The independent check can use the same environment policy as `run`:

```bash
scripts/release_python.sh scripts/production_release_gate.py check \
  --aws-region us-east-1 \
  --aws-profile=default \
  --expected-account-id 123456789012 \
  --expected-principal-prefix \
    arn:aws:sts::123456789012:assumed-role/edge-runtime-release/
```

Do not substitute the `run` journal for this command. The two passed manifests
and their ordered timestamps form the release pair consumed by the finalizer.
For custom names, pass `--output reports/custom-run.json --check-output
reports/custom-check.json` to `run`, then pass `--run-manifest
reports/custom-run.json --output reports/custom-check.json` to `check`.
The manifest's reproduction section contains those two complete top-level gate
commands; internal core/isolation/AWS/capacity-prep/soak steps remain in the run command
journal and are not presented as a second sequence to execute manually.

### Mandatory release documents

Create these three run-specific files under
`reports/release-documents/<run-id>/` and include all three with repeated
`--document` arguments:

- `ADMISSION.md`: exact run ID, candidate image ID, run/check manifest hashes,
  AWS identity boundary, `controlled_staging_small_canary` admission decision,
  required deployment-boundary reruns, proof that each deployed service tree is
  an immutable versioned revision retained through all referencing compile and
  Worker lifetimes, proof that each tenant/configuration identity has a distinct
  canonical `servicePath`, approver, and rollback trigger.
- `RISKS.md`: accepted native compatibility differences and fixed native bugs,
  remaining HTTP/2/WebSocket and npm/BYONM/workspace/ESZIP limits, AWS fault
  scope, loopback/network-policy requirement, accepted performance differences,
  the host-side compile-source ABA risk that hashes cannot exclude, and
  operational owners. Record that the v3 WORM receipt is bound to the archived
  same-account AWS policy; cross-account immutable replication remains a
  defense-in-depth improvement rather than part of this release contract.
- `REPRODUCTION.md`: exact commands, environment policy, source/image IDs,
  report locations, checksum verification, offline image load/smoke procedure,
  external trust receipt location, and final cleanup procedure.

Also include the stable contract documents
`docs/PRODUCTION_RELEASE_GATE.md`, `docs/COMPATIBILITY.md`,
`docs/MULTI_TENANT_ISOLATION.md`, and `docs/S3_AWS_MATRIX.md`. The operational
release is incomplete if any of these seven documents is absent from the
archive. These four exact files are part of the canonical source snapshot; the
snapshot does not sweep other files under `docs/`. The finalizer rejects
missing, duplicate, additional, or hash-drifted documents.

```bash
PROJECT_ROOT=$(pwd -P)
RUN_ID=$(scripts/release_python.sh -c \
  'import json; print(json.load(open("reports/production-release.json"))["run_id"])')
DOC_ROOT="reports/release-documents/${RUN_ID}"
RELEASE_ROOT="reports/releases/${RUN_ID}"

scripts/release_python.sh scripts/finalize_production_release.py \
  --run-manifest reports/production-release.json \
  --check-manifest reports/production-release-check.json \
  --output "$RELEASE_ROOT" \
  --document "$DOC_ROOT/ADMISSION.md" \
  --document "$DOC_ROOT/RISKS.md" \
  --document "$DOC_ROOT/REPRODUCTION.md" \
  --document docs/PRODUCTION_RELEASE_GATE.md \
  --document docs/COMPATIBILITY.md \
  --document docs/MULTI_TENANT_ISOLATION.md \
  --document docs/S3_AWS_MATRIX.md

(cd "$RELEASE_ROOT" && sha256sum -c SHA256SUMS)
```

The finalizer writes files as mode 0444 and directories as mode 0555. Those
modes reduce accidental local edits; they do not provide tamper resistance. A
user with ownership or elevated access can restore write permission, modify
artifacts, and regenerate `SHA256SUMS`. Treat the release as authentic only
after its checksum digest and release evidence have crossed an independent
trust boundary. Compute and retain the primary checksum-file digest separately:

```bash
PRIMARY_SHA256SUMS_SHA256=$(sha256sum "$RELEASE_ROOT/SHA256SUMS" | cut -d ' ' -f 1)
test "${#PRIMARY_SHA256SUMS_SHA256}" -eq 64
(cd "$RELEASE_ROOT" && sha256sum -c SHA256SUMS)
```

Send `PRIMARY_SHA256SUMS_SHA256` to the offline verifier through an
authenticated channel separate from the release copy. The verifier must receive
that value independently; setting it by hashing the copied archive on the
offline host does not establish a trust boundary.

### Offline candidate verification

Use a fresh Docker daemon whose image and container inventories are empty so the
smoke cannot use a cached candidate or an existing container. The following
reference launch places an independent `containerd` and a second `dockerd` in
one new network namespace, brings up only namespace loopback, disables
Docker-managed forwarding and bridges, and gives both daemons unique root,
state, namespace, PID, and Unix-socket paths. Supplying only unique dockerd data
and exec roots is insufficient because dockerd can still connect to the system
containerd socket. Run this stack on the offline host; do not point any of these
paths at the build daemon.

```bash
OFFLINE_DOCKER_ROOT=$(mktemp -d /var/tmp/go-edge-offline-docker.XXXXXX)
OFFLINE_DOCKER_HOST="unix://${OFFLINE_DOCKER_ROOT}/docker.sock"
OFFLINE_DOCKER_GROUP=$(id -gn)
OFFLINE_STACK_PID=

stop_offline_stack() {
  if test -s "${OFFLINE_DOCKER_ROOT}/dockerd.pid"; then
    sudo -n kill -- "$(cat "${OFFLINE_DOCKER_ROOT}/dockerd.pid")" \
      2>/dev/null || true
  fi
  if test -s "${OFFLINE_DOCKER_ROOT}/containerd.pid"; then
    sudo -n kill -- "$(cat "${OFFLINE_DOCKER_ROOT}/containerd.pid")" \
      2>/dev/null || true
  fi
  if test -n "$OFFLINE_STACK_PID"; then
    wait "$OFFLINE_STACK_PID" 2>/dev/null || true
  fi
}
trap stop_offline_stack EXIT

sudo -n env \
  OFFLINE_DOCKER_ROOT="$OFFLINE_DOCKER_ROOT" \
  OFFLINE_DOCKER_GROUP="$OFFLINE_DOCKER_GROUP" \
  unshare --net -- bash -ceu '
    ip link set lo up

    containerd \
      --config=/dev/null \
      --address="${OFFLINE_DOCKER_ROOT}/containerd.sock" \
      --root="${OFFLINE_DOCKER_ROOT}/containerd-root" \
      --state="${OFFLINE_DOCKER_ROOT}/containerd-state" \
      >"${OFFLINE_DOCKER_ROOT}/containerd.log" 2>&1 &
    containerd_pid=$!
    printf "%s\n" "$containerd_pid" >"${OFFLINE_DOCKER_ROOT}/containerd.pid"
    dockerd_pid=

    stop_inner_stack() {
      test -z "$dockerd_pid" || kill "$dockerd_pid" 2>/dev/null || true
      test -z "$dockerd_pid" || wait "$dockerd_pid" 2>/dev/null || true
      kill "$containerd_pid" 2>/dev/null || true
      wait "$containerd_pid" 2>/dev/null || true
    }
    trap stop_inner_stack EXIT INT TERM

    for attempt in $(seq 1 120); do
      test -S "${OFFLINE_DOCKER_ROOT}/containerd.sock" && break
      kill -0 "$containerd_pid"
      sleep 0.25
    done
    test -S "${OFFLINE_DOCKER_ROOT}/containerd.sock"

    dockerd \
      --host="unix://${OFFLINE_DOCKER_ROOT}/docker.sock" \
      --data-root="${OFFLINE_DOCKER_ROOT}/data" \
      --exec-root="${OFFLINE_DOCKER_ROOT}/exec" \
      --pidfile="${OFFLINE_DOCKER_ROOT}/dockerd.pid" \
      --containerd="${OFFLINE_DOCKER_ROOT}/containerd.sock" \
      --containerd-namespace=moby-geov \
      --containerd-plugins-namespace=plugins-geov \
      --group="${OFFLINE_DOCKER_GROUP}" \
      --bridge=none \
      --iptables=false \
      --ip6tables=false \
      --ip-forward=false \
      --ip-masq=false \
      --userland-proxy=false \
      >"${OFFLINE_DOCKER_ROOT}/dockerd.log" 2>&1 &
    dockerd_pid=$!
    wait "$dockerd_pid"
  ' >"${OFFLINE_DOCKER_ROOT}/stack.log" 2>&1 &
OFFLINE_STACK_PID=$!

for attempt in $(seq 1 120); do
  /usr/bin/docker --host "$OFFLINE_DOCKER_HOST" \
    --config /usr/share/empty version >/dev/null 2>&1 && break
  sleep 1
done
/usr/bin/docker --host "$OFFLINE_DOCKER_HOST" \
  --config /usr/share/empty version >/dev/null
```

Copy the finalized release and the independently delivered
`PRIMARY_SHA256SUMS_SHA256` to this host. Extract the hash-bound standalone
verifier from the source archive, then run it against exactly the isolated
socket. `OFFLINE_REPORT` must be outside the read-only finalized release.

```bash
test "$(sha256sum "$RELEASE_ROOT/SHA256SUMS" | cut -d ' ' -f 1)" \
  = "$PRIMARY_SHA256SUMS_SHA256"
(cd "$RELEASE_ROOT" && sha256sum -c SHA256SUMS)

OFFLINE_VERIFIER_ROOT="${OFFLINE_DOCKER_ROOT}/verifier"
mkdir -p "$OFFLINE_VERIFIER_ROOT"
tar -xf "$RELEASE_ROOT/source/source.tar" \
  -C "$OFFLINE_VERIFIER_ROOT" \
  source/scripts/engine_image_attestation.py \
  source/scripts/finalize_production_release.py \
  source/scripts/offline_release_smoke.py \
  source/scripts/release_host_runtime.py \
  source/scripts/release_python.sh \
  source/scripts/release_python_launcher.go
OFFLINE_REPORT="${PROJECT_ROOT}/reports/offline-release/${RUN_ID}.json"
mkdir -p "$(dirname "$OFFLINE_REPORT")"

"$OFFLINE_VERIFIER_ROOT/source/scripts/release_python.sh" \
  --docker-host "$OFFLINE_DOCKER_HOST" \
  "$OFFLINE_VERIFIER_ROOT/source/scripts/offline_release_smoke.py" \
  --release-root "$RELEASE_ROOT" \
  --expected-sha256sums-sha256 "$PRIMARY_SHA256SUMS_SHA256" \
  --expected-docker-host "$OFFLINE_DOCKER_HOST" \
  --output "$OFFLINE_REPORT"

sudo -n kill -- "$(cat "${OFFLINE_DOCKER_ROOT}/dockerd.pid")"
wait "$OFFLINE_STACK_PID" || true
OFFLINE_STACK_PID=
! sudo -n kill -0 "$(cat "${OFFLINE_DOCKER_ROOT}/dockerd.pid")" 2>/dev/null
! sudo -n kill -0 "$(cat "${OFFLINE_DOCKER_ROOT}/containerd.pid")" 2>/dev/null
trap - EXIT
```

The extracted static launcher's hash, its Go source, and the extracted
host-runtime module are part of the formal source snapshot. The launcher clears
the transfer host's ambient Python, Docker, proxy, loader, Compose, XDG, and AWS
selectors before the verifier imports any project module. The verifier
independently checks the
supplied checksum-file digest and every
`SHA256SUMS` entry, requires the daemon identity and exact empty image/container
inventory, loads only `images/go.image.tar.gz`, and proves the loaded image ID
equals the archive candidate. It starts the released `main` and `hello`
fixtures with `--network none`, required loopback policy, fixed resource limits,
and the content-addressed image ID. It requests health and `hello` over
container loopback, scans both log streams, records final exit state, removes
the exact container, and proves typed absence by ID, name, and labels. The
report must have exit code 0, `status: passed`, `pass: true`, no errors, and all
checks true. A version-only command is not release evidence.

If the isolated daemon runs on a separate host, copy the exact `OFFLINE_REPORT`
bytes back to the live verification workspace before creating the external
receipt. Do not parse and reserialize the JSON. The receipt and cleanup sidecar
both bind the byte-level SHA-256, so any transfer drift is a permanent failure.
Also carry the exact `OFFLINE_DOCKER_HOST` value over an independent
authenticated channel and supply it to cleanup; cleanup does not accept a value
merely read back from the report it is validating.

### External COMPLIANCE receipt

After offline smoke passes, use the checked-in publisher to create one
deterministic uncompressed PAX bundle. Its sorted `release/` members contain the
entire finalized archive, including its `SHA256SUMS`, and
`offline/offline-smoke-report.json` contains the exact report bytes. Member
uid/gid/mtime and modes are fixed, so the same inputs reproduce the same object
SHA-256 and size. The object must fit the publisher's single-PutObject limit of
5 GiB.

Each formal release provisions a new globally unique Object Lock bucket with
`--create-bucket`. This makes the durable absence-bound bucket creation intent
part of both immutable archives and prevents an existing bucket policy or key
history from weakening closure. Reusing an existing bucket is outside this
formal production procedure.

```bash
WORM_ROOT="$PROJECT_ROOT/reports/release-worm/$RUN_ID"
WORM_BUNDLE="$WORM_ROOT/release-offline.pax"
TRUST_RECEIPT="$WORM_ROOT/external-worm-receipt.json"
TRUST_INTENT="$TRUST_RECEIPT.intent.json"
BUCKET_CREATE_INTENT="$TRUST_RECEIPT.bucket-create.json"
WORM_BUCKET=replace-with-globally-unique-object-lock-bucket
WORM_KEY="go-edge-runtime/$RUN_ID/release-offline.pax"
WORM_REGION=$(scripts/release_python.sh -c \
  'import json,sys; print(json.load(open(sys.argv[1]))["expected_aws_identity"]["region"])' \
  "$RELEASE_ROOT/manifests/production-release-run.json")
WORM_PROFILE=$(scripts/release_python.sh -c \
  'import json,sys; print(json.load(open(sys.argv[1]))["aws_profile"])' \
  "$RELEASE_ROOT/manifests/production-release-run.json")
EXPECTED_AWS_ACCOUNT_ID=$(scripts/release_python.sh -c \
  'import json,sys; print(json.load(open(sys.argv[1]))["expected_aws_identity"]["account_id"])' \
  "$RELEASE_ROOT/manifests/production-release-run.json")
EXPECTED_AWS_PRINCIPAL_PREFIX=$(scripts/release_python.sh -c \
  'import json,sys; v=json.load(open(sys.argv[1]))["expected_aws_identity"]["principal_prefix"]; assert v; print(v)' \
  "$RELEASE_ROOT/manifests/production-release-run.json")
CLEANUP_DEADLINE_SECONDS=1800
AUDIT_RETENTION_DAYS=365
AUDIT_RETENTION_SECONDS=$((AUDIT_RETENTION_DAYS * 86400))
WORM_RETENTION_DAYS=366
mkdir -p "$WORM_ROOT"

"$PROJECT_ROOT/scripts/release_python.sh" \
  "$PROJECT_ROOT/scripts/publish_release_worm.py" \
  --release-root "$RELEASE_ROOT" \
  --offline-smoke-report "$OFFLINE_REPORT" \
  --bundle-output "$WORM_BUNDLE" \
  --receipt-output "$TRUST_RECEIPT" \
  --bucket "$WORM_BUCKET" \
  --key "$WORM_KEY" \
  --region "$WORM_REGION" \
  --profile "$WORM_PROFILE" \
  --retention-days "$WORM_RETENTION_DAYS" \
  --cleanup-max-seconds "$CLEANUP_DEADLINE_SECONDS" \
  --audit-retention-days "$AUDIT_RETENTION_DAYS" \
  --expected-account-id "$EXPECTED_AWS_ACCOUNT_ID" \
  --expected-principal-prefix "$EXPECTED_AWS_PRINCIPAL_PREFIX" \
  --create-bucket
```

The publisher uses `If-None-Match: *`, SHA-256 checksum headers, Object Lock
`COMPLIANCE`, and an explicit retain-until date. It verifies STS identity,
bucket ownership and location, versioning, Object Lock, the exact returned
version's full-object checksum and thirteen metadata bindings, and exact-version
retention before atomically publishing the local receipt. Before any S3
mutation it atomically persists `$TRUST_INTENT`, which binds a random publish
attempt ID, the first uploader session ARN, the exact local object, AWS trust
roots, selectors, and retention budgets. `$WORM_ROOT` must be on a filesystem
that supports Linux `O_TMPFILE`, and `/proc/self/fd` must be mounted: bundle,
intent, and receipt publication uses nameless inodes and atomic no-replace
links so a crash cannot expose a partial final file.
When `--create-bucket` is used, an exact HeadBucket 404 must precede a separate
no-clobber `$BUCKET_CREATE_INTENT`. That marker binds the publish intent,
attempt, bucket, region, and account before CreateBucket is issued. Resume may
accept an existing bucket only when this absence-bound marker already exists;
an attempt that first observed a pre-existing bucket cannot create the marker
or adopt that bucket on a later resume.
The executable policy rejects retention below 366 days, a cleanup deadline
below 1800 seconds, or audit retention below 365 days; it also requires the
total retention to cover the complete cleanup and audit budgets. These are
enforced inputs, not documentation-only defaults.

Network failure, signal, command timeout, an existing exact-key history, or any
mismatch fails closed. Before PutObject, all four handled terminal signals
abort with no upload. Once PutObject begins, the publisher defers the signal
only long enough to recover and durably record the exact VersionId, then exits
nonzero with `status: interrupted`; it cannot qualify until an explicit
`--resume` verifies the existing receipt online without another PutObject. A
fresh publication inventories the exact key before
PutObject and requires no versions or delete markers. Before the first receipt
is written, a second inventory must contain exactly the uploaded data version
and no delete marker. Never delete a retained bundle, publish intent,
bucket-create intent, or receipt after an interrupted attempt. Re-run the
identical command with `--resume`. Resume
accepts an empty state, a complete bundle alone, or a complete bundle plus
intent. It inventories the bounded exact-key S3 version history, performs a
checksum-enabled HEAD by each immutable `VersionId`, and adopts only one
version carrying the same attempt and intent hashes. A later version or delete
marker cannot hide that version. If a complete receipt already exists, resume
does no PutObject and performs an idempotent online exact-version verification.
The first uploader ARN remains in the intent, object metadata, and receipt even
when a later verifier has a different session ARN under the authorized role
prefix. The durable guarantee is the checksum-bound exact `VersionId` recorded
in the receipt. The publisher proves an unambiguous key history when it first
issues that receipt; later versions or delete markers do not change or hide the
retained exact version from exact-version verification.

The receipt must live outside the finalized release and contain exactly these
fields; additional or missing fields fail cleanup admission:

```json
{
  "schema": "go-edge-external-worm-receipt-v3",
  "status": "passed",
  "run_id": "20261010T120000Z-abcdef123456",
  "release_pair_sha256": "<64 lowercase hex>",
  "sha256sums_sha256": "<PRIMARY_SHA256SUMS_SHA256>",
  "archive_manifest_sha256": "<64 lowercase hex>",
  "candidate_image_id": "sha256:<64 lowercase hex>",
  "offline_smoke_sha256": "<64 lowercase hex>",
  "buildx_inspect_sha256": "<64 lowercase hex>",
  "aws_region": "us-east-1",
  "aws_profile": "default",
  "account_id": "288761729453",
  "principal_arn": "arn:aws:sts::288761729453:assumed-role/codeck_service_role/session",
  "publish_attempt_id": "<64 lowercase hex>",
  "publish_intent_sha256": "<64 lowercase hex>",
  "publisher_source_sha256": "<64 lowercase hex>",
  "aws_cli_sha256": "<64 lowercase hex>",
  "aws_ca_sha256": "<64 lowercase hex>",
  "storage_uri": "s3://retention-locked-bucket/go-edge-runtime/RUN/release-offline.pax",
  "bucket": "retention-locked-bucket",
  "key": "go-edge-runtime/RUN/release-offline.pax",
  "version_id": "<non-null immutable S3 version ID>",
  "object_sha256": "<deterministic bundle SHA-256>",
  "object_size_bytes": 123456,
  "metadata": {
    "run-id": "20261010T120000Z-abcdef123456",
    "release-pair-sha256": "<same value as top level>",
    "sha256sums-sha256": "<same value as top level>",
    "archive-manifest-sha256": "<same value as top level>",
    "candidate-image-id": "<same value as top level>",
    "offline-smoke-sha256": "<same value as top level>",
    "buildx-inspect-sha256": "<same value as top level>",
    "publish-attempt-id": "<same value as top level>",
    "publish-intent-sha256": "<same value as top level>",
    "publisher-source-sha256": "<same value as top level>",
    "aws-cli-sha256": "<same value as top level>",
    "aws-ca-sha256": "<same value as top level>",
    "uploader-principal-arn": "<same value as principal_arn>"
  },
  "retention_mode": "COMPLIANCE",
  "retention_until": "2033-01-01T00:00:00Z",
  "recorded_at": "2026-10-11T13:00:00Z",
  "retention_days": 366,
  "cleanup_max_seconds": 1800,
  "audit_retention_days": 365
}
```

The thirteen metadata values and their top-level bindings must agree byte for byte.
`storage_uri`, bucket, key, and non-null `version_id` identify one exact S3
version; `object_sha256` and integer `object_size_bytes` identify the complete
recovery bundle. Both timestamps are RFC3339; retention must be active and
leave at least the sidecar safety margin when cleanup starts. Only uppercase
`COMPLIANCE` is accepted. A writable local copy, `file://` URI, governance-mode
retention, unversioned object, ETag-only content claim, or receipt that cannot
be rechecked online is not a WORM trust boundary. The sidecar records raw STS,
bucket-control, exact-version HEAD, and retention command streams and hashes in
its own evidence.

### Final support cleanup and cleanup archive

Only after formal run, independent check, finalization, primary checksum
verification, offline smoke, and the external COMPLIANCE receipt have all
passed may the live support environment be removed. Do not run Compose teardown
manually. Derive the live soak path from the archived run manifest and invoke
the fail-closed sidecar:

```bash
SOAK_REPORT=$(scripts/release_python.sh -c \
  'import json,sys; print(json.load(open(sys.argv[1]))["inputs"]["soak"]["path"])' \
  "$RELEASE_ROOT/manifests/production-release-run.json")
: "${TRUST_RECEIPT:?set the exact v3 primary WORM receipt path}"
CLEANUP_ROOT="$PROJECT_ROOT/reports/release-cleanup/$RUN_ID"

"$PROJECT_ROOT/scripts/release_python.sh" \
  "$PROJECT_ROOT/scripts/release_cleanup_sidecar.py" \
  --release-root "$RELEASE_ROOT" \
  --offline-smoke-report "$OFFLINE_REPORT" \
  --expected-offline-docker-host "$OFFLINE_DOCKER_HOST" \
  --expected-live-docker-host unix:///var/run/docker.sock \
  --deadline-seconds "$CLEANUP_DEADLINE_SECONDS" \
  --audit-retention-seconds "$AUDIT_RETENTION_SECONDS" \
  --trust-receipt "$TRUST_RECEIPT" \
  --soak-report "$PROJECT_ROOT/$SOAK_REPORT" \
  --project-root "$PROJECT_ROOT" \
  --output "$CLEANUP_ROOT"

(cd "$CLEANUP_ROOT" && sha256sum -c SHA256SUMS)

CLEANUP_WORM_ROOT="$PROJECT_ROOT/reports/release-cleanup-worm/$RUN_ID"
CLEANUP_WORM_BUNDLE="$CLEANUP_WORM_ROOT/cleanup-evidence.pax"
CLEANUP_TRUST_RECEIPT="$CLEANUP_WORM_ROOT/cleanup-worm-receipt.json"
CLEANUP_TRUST_INTENT="$CLEANUP_TRUST_RECEIPT.intent.json"
CLEANUP_WORM_KEY="go-edge-runtime/$RUN_ID/cleanup-evidence.pax"
: "${WORM_BUCKET:?reuse the newly created formal WORM bucket}"
mkdir -p "$CLEANUP_WORM_ROOT"

"$PROJECT_ROOT/scripts/release_python.sh" \
  "$PROJECT_ROOT/scripts/publish_cleanup_worm.py" \
  --cleanup-root "$CLEANUP_ROOT" \
  --primary-trust-receipt "$TRUST_RECEIPT" \
  --bundle-output "$CLEANUP_WORM_BUNDLE" \
  --output-receipt "$CLEANUP_TRUST_RECEIPT" \
  --bucket "$WORM_BUCKET" \
  --key "$CLEANUP_WORM_KEY" \
  --region "$WORM_REGION" \
  --profile "$WORM_PROFILE" \
  --retention-days "$WORM_RETENTION_DAYS" \
  --audit-retention-days "$AUDIT_RETENTION_DAYS"
```

The sidecar independently revalidates the primary `SHA256SUMS`, archive
manifest, run/check pair, archived and live final-soak bytes, offline cleanup
proof, and exact raw WORM receipt, sibling primary publish intent, and sibling
bucket creation intent bindings. It requires the live
`go-edge-parity` container, network, Compose-ps, and attached-volume inventories
to agree. Every container must carry the exact project root, Compose file,
`/dev/null` environment-file, service, and non-one-off labels. The final-soak S3
container ID, name, image, running/OOM/restart state, network ID, and endpoint
must match live raw inspect output; no unowned network member or volume user is
accepted.

Online receipt verification invokes the fixed `/usr/local/bin/aws` path and
forces `AWS_CA_BUNDLE=/etc/pki/tls/cert.pem`; it does not resolve the AWS CLI
through `PATH`. Before either online check, the sidecar verifies the fixed
selector paths, their resolved files, and their directory hierarchies are
root-owned and not group/world writable, hashes the CLI and CA bytes into the
report, and removes ambient AWS endpoint and TLS certificate overrides from the
child environment.

Only after those checks pass does the sidecar write and fsync a transaction
journal containing the exact captured resources and intended commands. It then
uses only these exact command shapes, substituting the already validated
full IDs or exact volume name:

```bash
/usr/bin/docker --host unix:///var/run/docker.sock \
  --config /usr/share/empty container stop --time=20 FULL_CONTAINER_ID
/usr/bin/docker --host unix:///var/run/docker.sock \
  --config /usr/share/empty container rm FULL_CONTAINER_ID
/usr/bin/docker --host unix:///var/run/docker.sock \
  --config /usr/share/empty network rm FULL_NETWORK_ID
/usr/bin/docker --host unix:///var/run/docker.sock \
  --config /usr/share/empty volume rm EXACT_CAPTURED_VOLUME_NAME
```

Before each mutation it repeats the exact project label inventories and
read-only Compose-ps query, re-inspects the target, and rejects extra or changed
resources. Containers are stopped and re-inspected before removal. A network
must have no members before removal. A volume must have the same captured raw
inspect identity and zero users before removal. The sidecar never runs
`docker compose down`, `--remove-orphans`, a name-prefix sweep, or any deletion of an
uncaptured resource.

It records raw stdout, stderr, exit status, and every WAL intent/outcome, then
requires Docker's canonical typed inspect absence by each captured container ID
and name, network ID and name, and volume name. The project label inventories
and read-only `compose ps` must be empty. A `SIGINT`, `SIGTERM`, `SIGHUP`, or
`SIGQUIT`, hard command timeout,
ownership ambiguity, daemon error, late project resource, or partial residue
writes a failed sidecar and cannot qualify. Commands run in their own process
groups; TERM and KILL waits have hard deadlines.

`--deadline-seconds` is one monotonic wall-clock budget for the whole sidecar.
Every AWS and Docker timeout is capped by the remaining budget after reserving
bounded TERM/KILL cleanup and final evidence publication. Immediately before
the first stop, the sidecar computes the worst-case remaining command budget
from the exact captured container/network/volume counts and refuses mutation if
the remaining time cannot cover it. The report records requested and effective
timeouts, elapsed and remaining budget, and the admission calculation. The WORM
receipt must independently prove `retention_until >= recorded_at + cleanup
deadline + audit retention`. Both online checks also require its remaining
COMPLIANCE window at observation time to cover the whole cleanup deadline plus
365 days of audit retention. The cleanup publisher repeats that remaining-time
check initially, immediately before PutObject, and after remote publication
before it writes a local receipt. A still-locked but nearly expired primary
version therefore authorizes neither Docker mutation nor a cleanup PutObject.
The example's 366-day retention leaves at most about one day to finish the
offline/WORM/cleanup closure while preserving a 1800-second cleanup budget and
the complete 365-day post-cleanup audit window.

Docker provides no transaction spanning inventory, inspect, and removal. Formal
`run`, independent `check`, and cleanup each take an exclusive nonblocking
`flock` first on the opened project-root directory and then on
`reports/.go-edge-release-lifecycle.lock` for their full live
validation/mutation lifetime. The reports directory and lock are opened relative
to retained directory descriptors with `O_NOFOLLOW`; their device/inode,
ownership and modes are rechecked before release. The reports directory must be
owned by the invoking user and must not be group- or world-writable (use mode
0755 or 0700). The lock-file flock, rather than old bytes in a stale regular
file, is authoritative, and the holder truncates and fsyncs its run/mode/PID
record after acquiring it. A path replacement or contending formal command
fails closed.

This lock serializes only cooperating gate and cleanup processes. Keep every
other Compose/Docker lifecycle writer quiescent from the first ownership
snapshot through final absence. Full container and network IDs avoid same-name
substitution. Docker volumes have no immutable object ID, so an arbitrary
client that ignores this operational lock could delete and recreate the same
volume name between inspect and removal. Under that unsupported race, the
sidecar cannot prove it removed the originally observed volume. This procedure
is an exact captured-resource cleanup under cooperative locking and external
quiescence, not an atomic Docker transaction.

The atomic output is exactly `reports/release-cleanup/<run-id>/`. It contains
the before inventory, cleanup transcript, typed absence, offline cleanup proof,
and byte-for-byte copies plus hashes of the primary checksum file, archive
manifest, live soak, offline report, external receipt, and fsynced transaction
journal. Its output parent must be user-owned and neither group- nor
world-writable. Reservation retains descriptors for that parent, its lock,
staging tree and evidence tree, then performs every write and final
`renameat2(RENAME_NOREPLACE)` relative to those descriptors. It atomically
publishes without replacing an existing result, never creates and deletes a
named capability probe, and preserves an uncertain staging, temporary or lock
residue instead of deleting a pathname whose inode ownership can no longer be
proved. It revalidates parent and entry identities through publication and then
validates the bound persisted tree. Its files are mode 0444, directories are mode 0555,
and its own `SHA256SUMS` self-checks the full sidecar inventory. Those modes are
local read-only protection, not immutability. A crash can leave the lock and
`.in-progress` WAL for recovery review; it does not make Docker changes and
filesystem publication one atomic transaction.

`publish_cleanup_worm.py` makes the second external anchor. Its deterministic
PAX object contains the complete read-only cleanup tree plus byte-for-byte
copies of the v3 primary receipt, its publish intent, and its bucket creation
intent. It rejects a cleanup report unless every required sidecar check passed,
the exact resource absence proof passed, and the run, candidate image, release
pair, AWS account, region, profile, principal prefix, primary object, retention
budgets, source hashes, fixed AWS CLI, and CA trust all agree. It derives this
policy from the completed sidecar and primary receipt; command-line weakening
is unavailable.

The v1 cleanup receipt has exactly these top-level fields:

```text
schema status run_id candidate_image_id release_pair_sha256
primary_trust_receipt_sha256 primary_trust_intent_sha256
primary_bucket_create_intent_sha256 cleanup_sha256sums_sha256
cleanup_report_sha256 aws_region aws_profile account_id principal_arn
storage_uri bucket key version_id object_sha256 object_size_bytes metadata
retention_mode retention_until recorded_at publish_attempt_id
publish_intent_sha256 publisher_source_sha256 aws_cli_sha256 aws_ca_sha256
retention_days audit_retention_days
```

Its metadata has exactly these fourteen bindings:

```text
run-id candidate-image-id release-pair-sha256
primary-trust-receipt-sha256 primary-trust-intent-sha256
primary-bucket-create-intent-sha256 cleanup-sha256sums-sha256
cleanup-report-sha256 publish-attempt-id publish-intent-sha256
publisher-source-sha256 aws-cli-sha256 aws-ca-sha256
uploader-principal-arn
```

The durable v1 cleanup publish intent additionally binds the first uploader
ARN, archived principal prefix, exact object size and checksum, selectors,
retention time, and all receipt identity hashes before PutObject. The executable
policy requires at least 366 retention days, at least 365 audit days, and total
retention strictly longer than the audit period. Bundle, intent, and receipt
use the same `O_TMPFILE` no-clobber publication contract as the primary
publisher. There is no direct `O_CREAT` final-name fallback: unsupported
`O_TMPFILE` or atomic-link behavior fails before a fresh PutObject because the
intent must already be durable in the receipt directory.

A fresh cleanup publication requires an empty exact-key version inventory and,
before issuing its first receipt, exactly one data version matching the receipt
with no delete marker. On interruption, preserve the bundle and intent and run
the identical cleanup publisher command with `--resume`. A signal before its
PutObject produces no upload. A signal after PutObject begins permits exact
VersionId recovery and local receipt durability, but that invocation returns
`status: interrupted` and nonzero; the later explicit resume must verify the
unchanged receipt online and issue no second PutObject. Recovery inventories
and checksum-HEADs the bounded exact-key version history and accepts exactly one
version carrying the same nonce and intent hash. An existing receipt causes no
PutObject and must pass a new exact-version online check. The immutable contract
is the receipt's exact `VersionId`; later key history cannot alter those bytes.

For either publisher, if filesystem or LSM link capability changes after an
intent was created, a resume can recover the exact remote VersionId yet fail to
create the local receipt. That state is rejected and never reported as passed.
Preserve the exact bundle and all read-only intent files, move their bytes to a controlled
filesystem that supports `O_TMPFILE` plus no-replace hard links, and rerun the
same `--resume` command. Do not probe capability by linking and then unlinking a
temporary pathname: a same-UID replacement race could delete an unknown file.

The cleanup archive remains separate from the primary release archive; never
reopen or rewrite the primary archive to add late evidence. Production release
closure requires both exact-version COMPLIANCE receipts, both durable intents,
the primary bucket creation intent, and successful online verification.

## Host diagnostics during soak

The Go host exposes no new network or JavaScript diagnostics API. When
`EDGE_RUNTIME_DIAGNOSTICS_FILE` is set, it atomically writes an opt-in JSON file
containing goroutine, cgo, open-FD, OS-thread and Go heap/GC measurements. The
directory must already exist and be writable; otherwise startup fails. Set
`EDGE_RUNTIME_DIAGNOSTICS_INTERVAL` to a Go duration of at least 100 ms (default
10 seconds). The counter-only JSON file is mode 0644 so an unprivileged host
runner can read a root-owned container bind mount; protect the evidence directory
with host filesystem permissions.

The soak runner mounts a private evidence directory and enables this sampler:

```bash
scripts/release_python.sh scripts/release_soak.py \
  --image go-edge-runtime:local \
  --duration 24h \
  --roll-interval 6h \
  --sample-interval 30s \
  --process-sample-interval 5s \
  --cpus 2 \
  --memory 4g \
  --memory-swap 4g \
  --pids-limit 256 \
  --output reports/release-soak.json
```

The default runner creates a candidate container on the existing parity network,
switches new traffic to a healthy replacement before draining the prior
generation, and records every generation's final diagnostics and logs. It
requires the parity MinIO service, creates a uniquely named bucket owned by the
run. Before creation it persists a signed absence proof and a run-derived
creation intent. It claims ownership only after the create response, an empty
bucket stat, and empty object and multipart inventories agree. An ambiguous
create can be recovered only for the unique run-derived bucket after another
empty-bucket proof; an explicitly supplied bucket is never claimed or deleted
after an ambiguous create.

The workload must leave at least one semantically valid object under the
`contract/` prefix. Cleanup inventories objects and multipart uploads, attempts
all cleanup operations even when one command fails, and performs one bounded
retry sweep. Final absence is conclusive only when a later loopback SigV4
`ListObjectsV2` request returns HTTP 404 and a strict XML error containing
`Code=NoSuchBucket`, the exact bucket name and the exact resource path. The
pre-create and final proofs bind their `x-amz-date`, microsecond `signed_at`,
observation time and distinct MinIO request IDs to the creation/cleanup
timeline. Reusing the pre-create response as final evidence is rejected. The
endpoint is taken from the already validated MinIO loopback port binding, and
the report binds the raw UTF-8 XML, its byte count and SHA-256, plus credential
hashes from the support-container contract. Authorization, signatures and
plaintext credentials are never persisted. The runner also
prevents `mc` argv from entering the report or error ledger: timeouts and
command-start exceptions are reduced to an exception class, while unexpected
command streams are represented by byte counts and SHA-256 values. The access
and secret values remain represented only by their existing credential hashes.
`mc stat --json` remains a redacted diagnostic artifact because the pinned
client can emit a
bucket-bound but code-less error; it cannot establish absence by itself.
`AccessDenied`, a wrong code/bucket/resource/status, malformed XML, a different
endpoint or credential hash, or an ambiguous transport failure fails closed.
The final release orchestrator is responsible for starting MinIO and for
passing the exact image digest produced by the canonical gate.

For a short harness diagnostic:

```bash
scripts/release_python.sh scripts/release_soak.py \
  --image sha256:<candidate-image-id> \
  --duration 5m \
  --roll-interval 150s \
  --sample-interval 5s \
  --process-sample-interval 2s \
  --websocket-idle 65s \
  --minimum-scenario-successes 1 \
  --output reports/release-soak-diagnostic.json
```

Even if every assertion succeeds, that report has status `diagnostic_passed` and
does not satisfy the production gate.

The qualifying run uses one exact configuration: duration `24h`, rollout
interval `6h`, resource sampling `30s`, process sampling `5s`, diagnostics
interval `5s`, drain delay `5s`, drain timeout `90s`, WebSocket idle window
`65s`, rate scale `1.0`, and at least 100 successful operations per scenario.
Each candidate has 2 CPUs, a 4 GiB memory limit, `--memory-swap 4g` (which
disables container swap by making the combined memory-plus-swap ceiling equal
to the memory ceiling), a 256 PID limit, Docker init enabled, and
`--keep-containers` disabled. It runs the supervisor as `0:0` with a
read-only root filesystem, drops all capabilities, adds back exactly `CHOWN`,
`DAC_OVERRIDE`, `KILL`, `NET_ADMIN`, `SETGID`, and `SETUID`, disables privileged
mode, and enables `no-new-privileges=true`. `/run` is a 16 MiB no-exec tmpfs;
`/tmp` remains a 512 MiB executable tmpfs for user temporary data and the ONNX
cache at `/tmp/go-edge-ai-cache`. Compiled Deno standalone state is placed in
the per-generation `/var/lib/go-edge-runtime` state volume. That volume uses the
Docker local driver with `type=tmpfs`, a 2 GiB size, and 100,000 inodes. User workers still run
as UID/GID 65532 with no effective, permitted, or ambient capabilities. The gate
records both requested and resolved configuration and rejects drift in those
fixed values, shortened elapsed duration, or a run that is merely labelled
diagnostic.

## Soak acceptance

The report fails unless all nine workload classes have zero request failures,
each blue/green replacement becomes healthy within 120 seconds, traffic switches
only after readiness, the old generation stops within 45 seconds and drains
within 180 seconds with an expected exit, every scheduled waitUntil completion
appears in logs, host and Docker resource samples remain fresh, and
goroutine/FD/thread/heap/process/worker growth stays within the recorded bounds
for each generation. Rollout start and traffic-switch timestamps must remain
bound to each configured six-hour node. The source tree is hashed at start and
checked again after the final container exits.

The compile cache additionally requires the host to expose every service tree
as one immutable, versioned revision for the full lifetime of all compilations
and workers that reference it. The container's read-only bind mount prevents
tenant writes, but it does not prevent a host process from modifying the
backing tree. A deployment must publish a new revision at a new path, or
atomically switch a revision pointer; retain the old tree until its in-flight
compilations and workers finish; and never edit or replace files inside a
published revision. Pre/post graph resolution and source hashes reject ordinary
dependency-set and content drift. They cannot prove the absence of an ABA edit
that changes and restores bytes within one compile window.

The schema-v5 soak evidence follows every live generation from an immediate
boot snapshot through health checks, warmup, draining, TERM handling and a
Docker-state proof after exit. Each process observation records its start and
finish boundaries. The gate uses those boundaries conservatively when checking
watcher gaps and zombie duration, and binds container lifetimes to Docker's
`StartedAt` and `FinishedAt` values.

Before launching the first generation, the runner requires at least 4.5 GiB of
host `MemAvailable` and zero host swap. It records existing running containers
without treating unrelated unlimited containers as proof of candidate safety.
The preflight, host read, and inventory timestamps must be ordered, finish
within five minutes, and fall between report start and workload start. Every
launch admission must occur after that completed preflight and no more than
three minutes before the corresponding recorded Docker start. Continuous samples require
at least 1 GiB host availability and zero swap. These are admission bounds for
the dedicated verification host. On a shared host, unrelated processes can
consume memory between samples, so a passing report does not replace workload
isolation, node reservation, or production memory alerts.

The fixed ready-to-serve candidate budget is 3984 MiB: a 2 GiB state tmpfs,
512 MiB work tmpfs, 16 MiB run tmpfs, 896 MiB process RSS high-water allowance,
and a 512 MiB safety allowance. The independent gate recomputes that total and
requires it to fit the 4096 MiB cgroup limit. The forced pre-cleanup warmup can
temporarily exceed the 896 MiB summed-RSS allowance because `VmRSS` counts
shared pages once per process. Its explicit warmup-boundary samples require
`memory.current` at or below 3 GiB, while every raw memory sample requires
`memory.peak` at or below 3.5 GiB, zero swap, and zero critical OOM events. The
mandatory cleanup proof must bring summed RSS to or below 896 MiB before
readiness. Each generation is bound to its
full container ID, init PID, and the exact cgroup-v2 path
`system.slice/docker-<64-hex-container-id>.scope`. Five-second process observations carry the matching
raw `memory.current`, `memory.peak`, `memory.max`, swap counters,
`memory.events`, `memory.events.local`, and selected `memory.stat` counters.
Each embedded host observation must precede its memory sample by no more than
five seconds, preventing replay of an older healthy host reading.
Every memory timestamp must fall between its generation's Docker start and stop
and must agree, within two seconds, with `observation_started_at +
elapsed_seconds`. The launch baseline must follow launch-contract validation;
the pre-stop sample must follow the generation's traffic cutoff. A rollout's
`roll-pre` sample must fall between the rollout start and the replacement
container's Docker start.
The gate requires `memory.max=4 GiB`, swap current/max zero, peak no greater
than 3.5 GiB, warmup current no greater than 3 GiB, at least 1 GiB host
availability, monotonic event counters, and zero baseline delta for `max`,
`oom`, `oom_kill`, and `oom_group_kill`. Those four counters must also be
absolutely zero in both `memory.events` and `memory.events.local` at every
sample, including launch baseline, so a pre-existing OOM cannot be hidden by an
unchanged delta. Every generation must include launch,
warmup-before, warmup-after, process-watch, rollout where applicable, and final
pre-stop evidence. Every non-post-stop process observation, including TERM
shutdown observations, carries its exact top-level memory sample. One separate
`shutdown-signal` sample must occur after TERM and be bound to the container's
recorded shutdown time and sample ID.

The launch baseline also records the hierarchical `system.slice`
`memory.events` counters. After Docker reports exit, the runner proves the
exact child cgroup path is absent and reads the same parent again. Parent event
counters must be monotonic and the `max`, `oom`, `oom_kill`, and
`oom_group_kill` deltas must be zero. Baseline, shutdown, child-absence, final
parent, and closure timestamps must be ordered, and the closure must occur
after the recorded shutdown elapsed time. Its wall timestamp and elapsed value
must agree within two seconds, and it must precede both the container's final
evidence collection and the report finish. The persisted memory analysis is accepted only when it
exactly equals the gate's recomputation from those raw samples.

Warmup issues the exact eight `force=1` probes twice. They map to five unique
services in the recorded order, including three duplicate-service probes. The
first round must finish with exactly five builds, five entries, and three hits;
the second with five builds, five entries, and eleven hits, an exact hit delta
of eight. Both rounds must leave pending and active compiles at zero, keep
maximum active compiles at one, and remain within the fixed 768 MiB
compiled-cache ceiling. No `deno compile` process may remain. Warmup state must stay at or
below 1.25 GiB and retain at least 768 MiB of the 2 GiB state quota. Both warmup
rounds deliberately create sixteen forced workers. Before the generation can
become ready, the runner calls the fixed
`/_internal/cleanup?timeout=10000` endpoint and requires exactly sixteen active
workers before cleanup, an HTTP 200 integer response of sixteen, a retired
counter delta of sixteen, and zero active workers afterward. The internal
endpoint permits only `GET`, no unknown or repeated query
keys, and either no timeout or one canonical decimal integer from 0 through
30000; empty, signed, padded, fractional, exponent, alternate-radix, duplicate,
and out-of-range values fail closed. A separately
`warmup-cleanup` process/cgroup observation must then show zero UID
65532 workers, zero zombies, no PID reaps, and aggregate RSS at or below 896
MiB. Its full container, generation, cgroup, wall-clock, elapsed-time, and
memory-sample identity is independently rebound by the release gate. Every
process observation between that proof and readiness must remain quiescent;
the compiled cache must remain unchanged at five builds, five entries, and
eleven hits.

Both warmup memory sample IDs, the cleanup journal, compiler-process inventory,
and state-volume quota proof are recomputed before admission. Their wall and
elapsed timestamps must satisfy container-start <= warmup-before <= cleanup
start <= cleanup process start <= cleanup process finish <= cleanup finish <=
compiler inventory <= state-volume observation <= warmup finish <=
warmup-after <= container-ready. Cleanup is limited to 25 seconds and the full
warmup memory window to 120 seconds.

Every generation binds a complete candidate launch contract: candidate image
ID, run label, Docker init, entrypoint, command, working directory, required
environment plus a canonical hash of the complete environment, container user,
read-only-rootfs flag, exact dropped and added capability sets, privileged flag,
security options, tmpfs mounts, CPU/memory/memory-swap/PID limits, the sole Docker network,
loopback-only dynamic port publication, the exact read-only function and
writable diagnostics bind mounts, and one read-write local state volume mounted
with `volume-nocopy`. The state volume name is derived from the run ID and
generation. Its run, generation, resource-kind, and random ownership-nonce
labels must match the checkpointed ownership ledger before any cleanup may
delete it. Immediately before shutdown the runner writes
a safe projection of the selected Docker inspect fields to
`reports/release-soak-runtime/<run-id>/generation-<generation>/pre-stop-inspect.json`.
The projection never stores `Config.Env` or any `NAME=value` value. Its strict
`EnvironmentProof` records sorted variable names, entry count, the canonical
complete-environment SHA-256, and SHA-256 values for required variables. This
still proves that the environment did not change between launch and shutdown
without placing raw environment material in the runtime sidecar.
The report stores that exact relative path and its SHA-256. The gate rereads the
artifact, verifies its strict JSON field set, value-free environment proof and
hash, reconstructs the launch contract independently, and requires it to match
the launch evidence before the shutdown timestamp. Logs and host diagnostics are
likewise bound to the same run/generation directory. A missing, moved, modified,
malformed, post-stop, semantically inconsistent, or raw-environment-bearing
inspect artifact rejects the release.

Volume creation is fail-closed: a name-bound `docker volume inspect` must first
return exactly Docker's typed missing-volume response, creation output must name
that volume, and a safe inspect projection must prove the local driver and all
four ownership labels. The recorded precheck time also bounds Docker's
second-precision `CreatedAt` value with less than one second of precision
tolerance. The report excludes Docker's host `Mountpoint` and the
container mount's host `Source`; it binds their safe projections with the same
SHA-256 value. Before deletion, the runner proves the owned container is absent
and then timestamps an empty `docker ps --filter volume=<name>` attachment inventory;
it then removes the volume and records the exact, name-bound post-remove absence.
The successful report schema retains only the exact command output required by
the gate: a name-bound create or removal success, an empty attachment or
run-label inventory, or a typed name-bound inspect absence. Container and
volume removal, volume creation, attachment and residual inventories, and
inspect operations retain every other stdout/stderr stream only as byte counts
and SHA-256 values. Command exceptions likewise omit argv and raw streams. A
failed cleanup therefore cannot archive raw container environment values, host
volume paths, credentials, or arbitrary daemon output.
Finalization walks the persisted ownership ledger across every generation and
performs at most two sweeps so a transient removal failure can be retried while
its first failure remains release-blocking evidence. The final report and the release gate independently
require both the run-label volume inventory and direct inspection of every
expected deterministic name to show zero volumes, which also catches label loss
or a same-name replacement.

Every resource sample and the final pre-shutdown evidence record state-volume
bytes and inode counts. The observation binds the deterministic volume,
generation, container and mount destination. It also records container-side
`statfs` block size/count, total capacity and inode capacity, plus a safe
mountinfo projection and hash. The gate requires exactly one `tmpfs` mount at
the state destination and independently recomputes
`block_size * total_blocks = 2 GiB` and `total_inodes = 100000`; Docker volume
options alone are insufficient evidence. At least one resource sample and the
final pre-shutdown observation are required. Each generation also has at most
256 MiB and 10,000 inodes of observed steady growth after warmup. Values equal
to any bound are accepted; exceeding one by a byte or inode fails. This is a
hard quota for the fixed Docker soak topology. A different production volume
driver must supply and re-prove equivalent enforcement at its deployment
boundary.

For each scenario and generation, the raw `attempt_journal` contains exactly
the admitted elapsed time, finished elapsed time, Boolean outcome, and latency
in milliseconds for every attempt. The gate validates finite nonnegative and
monotonic times, admission before finish, recorded latency within 5 ms of the
elapsed interval, serial execution within each scenario, and the scenario's
operation-duration limit. No admission may cross its generation's active
boundary, and every admitted attempt must finish before shutdown. The gate then
recomputes attempts/successes/failures, admission journals,
first/last admission, last finish, maximum admission gap, latency histogram,
and cross-generation scenario totals from those events. Persisted continuity,
latency, and aggregate summaries must equal the recomputation exactly; summary
counters alone are not acceptance evidence.

The final generation closes admission atomically at the configured workload
deadline before waiting for scenario threads. `active_finished_at` therefore
means that no new request can enter; an already admitted slow request or
WebSocket may finish later and remains in its attempt journal. The gate binds
that final cutoff to `workload_started_at + duration`, requires every
generation's cutoff to precede container shutdown, and rejects an early or late
cutoff that could hide a traffic gap. The runner rechecks stop and deadline
inside the same target lock, including the race where a rollout container has
started but has not taken traffic, so no request or generation can cross the
recorded boundary.

Host diagnostics use a `stat-read-stat` stable snapshot with at most three
attempts. Sample wall time, monotonic elapsed time and file age are recorded from
one observation point only after the stable read. A continuously changing file
becomes an explicit sample error, and any diagnostic older than 15 seconds is
rejected. Resource cadence has both lower and upper bounds, so duplicated dense
samples cannot be used to hide gaps. Acceptance checks absolute high-water
limits, full-sequence draw-up, five-window medians, active-worker peaks and
growth, monotonic request counters, and the retired-worker rate for every
generation. The retired-worker ceiling is 5/s because the fixed workload runs a
global zero-idle cleanup every 15 seconds and can retire several bounded service
pools in one sample interval. Active workers, child count, RSS and container
limits independently bound retained resources; a non-monotonic counter or a
rate above that workload-calibrated ceiling still fails closed. The 896 MiB
RSS, 192-process, and 64-worker-UID high-water limits are checked against every
five-second process observation from readiness through shutdown, as well as
the resource series, so a peak between resource samples cannot be hidden.

Each zombie identity contains the host PID and Linux process start-time ticks,
so PID reuse cannot merge two processes. A single snapshot that disappears at
the next observation is retained as a transient reap-window event. The gate
rejects an identity whose proven observation span reaches ten seconds, an
identical PID/start-time identity that disappears and later reappears, a zombie
still present before container stop, a sampling blind window beyond the
declared bound, or a report whose zombie/resource summary cannot be recomputed
exactly from raw samples. Resource snapshots are cross-bound to the matching
process snapshot. WebSocket checks validate the upgrade, control-frame syntax,
ping/pong traffic throughout the 65-second idle window, binary echo and normal
close handshake.

Ordinary non-zombie child processes are retained as aggregate count, RSS and UID
evidence together with the Docker/cgroup PID ceiling; zombie processes retain
exact PID/start-time identities. The report deliberately does not archive
ordinary child command lines or environments. This bounds process growth and
detects persistent zombies, but it is not a full per-process identity audit.
The admission result therefore remains limited to the declared fixed Docker
topology and requires deployment-boundary process telemetry for broader use.

Historical reports remain immutable evidence and cannot be reclassified after a
gate change. In particular, the six-minute three-generation report
`release-soak-audit-v5-roll6m-20261009T211449Z.json` remains failed because its
generation-two and generation-three post-ready samples recorded about 1.23 GiB
summed RSS. Only a fresh report produced from the updated source snapshot and
the exact candidate image can validate the pre-ready cleanup correction. No
historical report constitutes a production release pass.
