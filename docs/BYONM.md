# BYONM ESZIP execution and packaging

The canonical full gate passed from `2026-09-14T18:22:43Z` to `2026-09-14T18:43:31Z`, image `78814be9cc98c6dcdd753b627bcc9f72db11b2aedebbbaa0d989d5a251d9ddf3`. All 14 packaging, 60 offline execution and 26 public extraction cases passed alongside every existing stage. [Immutable comparison](../reports/COMPARISON-byonm.md). This snapshot has no new performance measurement.

The loader restores a BYONM archive's validated local VFS in a new private
workspace. It keeps emitted module bytes, local package metadata, dependency
layout and in-workspace symlinks. It recovers the serialized import map with
its original base and scopes, and local workspace package exports. The host
adds only archived node_modules directories to the existing read-only package
facade. User functions still cannot read their source or host files.

The packager invokes independent Deno 2.1.4 compilation without executing the
application. For graphs containing local external package modules, Go reads
the libsui 0.5 Linux ELF footer and Deno's length-delimited standalone data,
validates sizes, paths and VFS file offsets, and emits Supabase ESZIP/rkyv
metadata. The temporary executable is not run. Only the independent denort
compiler download is shared; module caches are private to each packaging call.
Source, remote modules, package files, symlinks and workspace resolution are
converted by Go; Supabase's Rust runtime is only a test comparator.

The source references are pinned Deno 2.1.4
`cli/standalone/{serialization,binary,virtual_fs}.rs`, libsui 0.5.0 `lib.rs`,
and native `crates/{deno_facade,fs}`. The metadata encoder must preserve rkyv
field/subtree order, including empty vectors. A first conversion passed Go's
reader but failed native rkyv validation because workspace bytes followed VFS
bytes. The invalid archives, image, interrupted matrix and validator output
are retained. They are not successful interoperability evidence.

## Evidence before integration

The initial native archive failed Go with an unsupported vfs scheme. The
loader prototype subsequently passed 20 native/Go main/user observations for
simple imports, scoped import maps, nested dependencies and package exports,
CommonJS asset reads, local workspace exports and internal symlinks. Four
more observations establish source/package/host visibility boundaries.

The old client had a one-second HTTP timeout, which could cancel a cold boot.
A separate request timeout was added to the probe; original failed outputs
remain. After allowing boot completion, CommonJS failed with a concrete package
asset NotFound. Restoring archived package-directory authorization fixed it.

The final staging image `0d1ed5f1100b085b36d56464f9f4c653b8d02e7c9ac3cd02b045b1b52e4b7226` passed
14 offline producer checks, 60 native/Go main/user executions and 26 public
extraction checks. Both producers are covered for seven local fixtures; an
additional Go-produced HTTP redirect/TypeScript/JSON archive runs after its
loopback download server has closed. Main static-asset reads return NotFound;
user reads succeed, matching native. Source/package/host visibility is asserted
separately. The ESZIP package passed real-engine race tests (3.673 seconds).

Long symlink names reproduced a second rkyv subtree-order failure in dest_parts.
The encoder now writes the link name before its target components. Both short
and long native link fixtures have round-trip tests; the full producer matrix
uses long names. Initial failures and first-pass short-link evidence remain in
reports. The canonical gate has not yet run this integrated implementation.
No performance claims follow from staging evidence.

## Remaining work

The standalone conversion currently requires Linux and a Deno 2.1.4/libsui 0.5
layout. It is selected for graphs with local external package modules. Broader
manual configurations without such graph entries, versioned workspace exports,
all resolver options, registry credentials and complete managed peer-context
conversion remain open. User filesystem and symlink behavior still require
broader adversarial coverage. Unknown absolute file import-map targets and
collisions with private root configuration/map files are rejected. The archive
size limit remains 256 MiB. Full native parity remains unfinished.
