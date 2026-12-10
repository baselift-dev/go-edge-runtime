# Independent Deno execution engine

`bash scripts/build_engine.sh` builds Deno 2.1.4 CLI and `denort`, packages them
into `go-edge-deno-engine:2.1.4-resources-v5`, and records their SHA-256 values in
`reports/engine-build-manifest.json`. Run this before a direct `docker build`;
`scripts/verify.sh` performs the step automatically. The first source build needs
network access, Docker, Python 3, curl, git, tar and flock, several GiB of disk,
and up to 6 GiB of container memory. Subsequent builds reuse Cargo outputs.

The source archive is pinned to Deno v2.1.4, commit
`b32ed7516cfdaaff76203ca530796d6a1235568d`, archive SHA-256
`218346a11671b858ec4c5e6202d489ce66ea11bcf131af2f803f3bf37d97330a`.
`Dockerfile.builder` pins Rust 1.82.0 on Debian bookworm. Cargo uses `--locked`;
release LTO is disabled and codegen units are 16 to contain build cost. The
manifest records these choices and exact output hashes; it does not claim
bit-identical rebuilds or performance equivalence with upstream release builds.
Only Linux amd64 has been executed in the current comparison environment.

The upstream patches:

- Enables Deno's own inspector in standalone executables, controlled by the Go
  host's `GO_EDGE_ENGINE_INSPECT_ADDR` and `GO_EDGE_ENGINE_INSPECT_MODE` process
  variables. Go passes function environment values separately through stdin.
- Reports the actual bound port when the inspector requests port zero. Go binds
  one public listener and relays CDP to private loopback engine listeners.

- Adds a private Linux resource mapping with active-isolate CPU, per-entry timer
  epochs, V8 heap/external allocations and allocator pressure. Go inherits one
  sealed-size memfd; Deno maps and closes it before application code. The mapping
  never enters the JavaScript resource table. ArrayBuffer allocation budgets and
  near-heap-limit notifications run inside V8; Go owns cancellation and retirement.
  [Resource contracts](../docs/RESOURCES.md) describe measured boundaries.

- Add private one-shot runtime-initialization callbacks to `deno_core`. The
  trusted wrapper raises the flag immediately before the application graph and
  the dynamic module evaluator lowers it at the matching V8 boundary. The
  bootstrap deletes both callbacks before user code. See the
  [runtime initialization contract](../docs/RUNTIME_INITIALIZATION.md).

- Computes `node:crypto` SHA-1, SHA-256, SHA-384 and SHA-512 hashes with
  `ring`, which Web Crypto digests already use. The RustCrypto `sha1`/`sha2`
  crates fall back to a portable implementation on CPUs without SHA
  extensions; on the comparison host (no SHA-NI) `createHash("sha256")` took
  8.2 ms per MiB against 3.9 ms for `crypto.subtle.digest`. Names, digests,
  `copy()` and output-length errors are unchanged; other algorithms keep their
  crates.

- Lets the Node globals interceptor skip its stack walk in isolates that have
  not compiled a Node-mode script. Each access to `setTimeout`, `clearTimeout`,
  `Buffer` and the other managed globals otherwise asks V8 for the calling
  script, about 1.3 µs on the comparison host. Node-mode options come only from
  `create_host_defined_options` (npm modules, `node:vm`) and the CommonJS
  wrapper, which now mark the isolate first; after that every access takes the
  original path.

- The native frame op writes each request frame with one write and reads the
  host's frames through a 16 KiB buffer. The host sends a small response's
  metadata, body and end frames together, so one read takes all of them.
  `connectUnix` opens the same protocol on the host's private Unix socket;
  `connect` keeps the loopback TCP fallback.
  The same patch gives the bootstrap two `Deno.serve` helpers. One replaces a
  served request's URL and header list in place, so the handler's request,
  its `clone()` and `new Request(request)` carry the public URL without the
  transport headers, and no second `Request` is built. The other builds a
  relayed response from the host's already-validated status and header list.

Before constructing the application worker, the standalone engine or patched
CLI fallback writes the
ordered startup lines `GO_EDGE_INSPECTOR_MAIN <compiled-bootstrap-file-URL>`,
`GO_EDGE_INSPECTOR_PROTOCOL v5 <mode>`, and
`GO_EDGE_INSPECTOR_ADDR <loopback-address>` to a dedicated inherited Linux Unix
socketpair. An
`inspect-wait` or `inspect-brk` worker additionally writes
`GO_EDGE_INSPECTOR_WAIT_READY <mode>` after Deno Core has installed its blocking
state. The engine closes its only write descriptor after `ADDR` for `inspect` or
after `WAIT_READY` for a waiting mode. Go accepts only bounded, newline-terminated
UTF-8 records in the exact sequence and publishes the target only after EOF.
Application stdout and stderr never enter this parser. Go withholds bootstrap
stdin until the transcript and EOF pass, so a stock engine cannot run user code
to guess or write the inherited descriptor. Ordinary `/proc/<pid>/fd` open
cannot recreate a socket endpoint. When the owner firewall requires UID 65532,
Go executes only the exact digest-pinned inspector engine as root. At its first
entry point the engine sets `PR_SET_DUMPABLE=0`, removes the fixed identity
variables, clears supplementary groups, sets every real/effective/saved GID and
UID to 65532, sets `PR_SET_DUMPABLE=0` again, and verifies the final IDs, empty
groups and zero inheritable/permitted/effective capabilities before emitting a
record. Go checks the final `/proc` identity before accepting EOF. This order
avoids `exec` resetting dumpability after an earlier Go-side credential change
and prevents `pidfd_getfd` access without relying on a container seccomp rule.
Both Go and the engine require `fs.suid_dumpable=0` before the UID transition,
so that transition cannot create a scheduler-visible dumpable interval.
Before dropping root the engine sets and verifies `PR_SET_NO_NEW_PRIVS=1`; both
the engine and Go verify it remains set, so a later exec cannot use setuid bits
or file capabilities to regain privilege even though `CapBnd` remains populated.
After the CLI or standalone path has copied and cross-checked the private
address, mode and main-module settings, it removes all inspector control
variables from the process environment. Waiting callbacks consult the installed
socket state directly, so application code and descendants cannot observe those
host-only values.
Exact URLs survive Deno's
compile-time path relocation and distinguish the root target from private S3
helper targets. Deno Core immediately polls each newly accepted handshake before
parking, so a first CDP command cannot be queued before its receiver registers a
waker. The later upstream `deno_core` change
[`d93ef4bb1013`](https://github.com/denoland/deno_core/commit/d93ef4bb1013ef1bff9e7cb9e0dab70423554cbb)
uses the same immediate re-poll shape. The package capability is
`standalone-inspector-v5`; Go explicitly rejects v4 and older engines. The
production Go binary also embeds the exact archive and patched CLI SHA-256 values and requires
each live artifact and manifest value to match; an unsigned manifest cannot
authorize a substituted engine. Resource accounting additionally requires
`isolate-resources-v3`; exact user-module initialization requires
`runtime-init-v1`. The experimental native framed transport requires the
additional package capability `native-frame-v1`; it exposes only the trusted
host capability used by the opt-in Go framed path, while older engines fall
back to the JavaScript framed transport. The host verifies the archive hash
before accepting these capabilities. Main inspection additionally verifies the
independent patched CLI binary.

CommonJS entrypoints use the exact digest-pinned patched CLI fallback rather
than the standalone path. Go supplies the matching native `--inspect*` flag and
the trusted bootstrap URL; the CLI validates both against the private host
configuration and completes the same socket, EOF and stdin-gate protocol.

The Go CDP relay installs a temporary instrumentation breakpoint to pass the
private bootstrap and stop before the first application dependency. Worker
creation returns while inspection is waiting; HTTP readiness is separate. Main
inspection is always ordinary `inspect`; event workers are excluded.

This engine contains upstream Deno/V8, not Supabase's Rust runtime. A stock
standalone archive lacks the exact initialization boundary and is rejected at
startup. The custom bookworm binaries require GLIBC >= 2.35 and cannot run
directly on the current older host libc.

The package's Deno license is copied into the runtime image. Deno contains its
own third-party components; the upstream source archive is retained in the build
cache. Broader inspector lifecycle/resource interactions remain part of the
unfinished full-parity goal.

The resource protocol also records full mem-check captures, pending background tasks,
and engine failure text. The Go bootstrap captures and deletes private native
functions before importing application code. Go writes notification bits; the
Deno sampler submits them through Deno's native task spawner. User workers no
longer need private JavaScript signal polls or periodic statistics timers, which
would otherwise keep unresolved top-level awaits alive. Completed modules stay
available in the native host loop until cleanup, without adding JavaScript ops.
Engine failure capture is bounded to 3072 UTF-8 bytes; truncation is explicit.
Release admission is determined only by the current immutable production report;
historical staged and 40-stage results do not attest a rebuilt inspector engine.
The earlier 60-sample image benchmark is frozen in
[`COMPARISON-runtime-init-v4.md`](../reports/COMPARISON-runtime-init-v4.md).
