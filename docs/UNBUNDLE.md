# Public ESZIP bundle and unbundle commands

The CLI uses a dedicated extraction implementation. The private runtime loader
still uses fresh directories, generated import maps and source-map restoration;
its execution/isolation contract is unchanged by this CLI work.

`unbundle --eszip archive.eszip` defaults to `./`. The output directory may exist,
matching files are overwritten, and unrelated files remain. New directories and
files honor the process umask. The success message names the requested output
path, as in the pinned native command.

For managed archives, extraction selects local file specifiers, uses the native
lowest-component-count path as its base, and writes their source bytes. It does
not append an import map, source map or reconstructed npm install. HTTP modules
are omitted. All static resource specifiers are exposed as local file aliases,
including binary contents. URL-escaped path names stay escaped, matching native
CLI extraction. A source map already present in archive bytes remains present.

For BYONM archives, the command exports the stored virtual-directory entries,
including local node_modules. It rejects archived symlinks, as native does.
Runtime and producer support has a separate [BYONM contract](BYONM.md); CLI extraction alone does not establish it.

`bundle --output -` and `bundle --output=-` write ESZIP bytes to stdout. They do
not create a file named `-`. The binary stdout is consumed successfully by the
native unbundle command in Docker tests.

## Evidence

The native comparator is the v1.76.2 image digest pinned in Compose. The source
audit covers `cli/src/flags.rs`, `cli/src/main.rs`,
`crates/deno_facade/{lib,metadata}.rs`, `crates/deno_facade/eszip/mod.rs`, and
`deno/util/path.rs` in the sibling native checkout.

The Docker unbundle probe compares file paths, SHA-256, lengths, modes,
directories, exit status and success stdout on identical input archives. It
covers both producers, default/existing output, overwrite, umask 002/027,
decorators, static resources, managed npm and an offline BYONM fixture. Six
additional native repository migration fixtures cover v0, v1, v1.1 with different
checksums, and corruption. Legacy migration warnings and backend error formatting
are retained as raw stderr; exact stderr wording is outside those assertions.

The legacy fixtures are read-only inputs from the supplied native checkout,
default `../edge-runtime/crates/base/test_cases/eszip-migration/npm-supabase-js`.
`--legacy-root` can provide the same fixture directory elsewhere. Every archive
hash is recorded. BYONM is bundled from a local fixture in a network-disabled
native container. Both comparators run under the invoking UID/GID so host
verification can inspect all output; traversal errors fail the probe.

Staging evidence before adoption: 42 unbundle observations and 4 stdout bundle
observations passed for image
`2418535270a859daa1bb6843eb9bfcec78647d328aafa5d6cb14ec8d9dee0763`.
The stage manifest records its binary/source and result hashes. These are not
claims about a later canonical image. The original CLI baselines are preserved,
including an invalid initial file listing caused by root-owned mode-0700 output;
that attempt is explicitly superseded by the UID/GID-corrected comparison.

The canonical gate subsequently passed all 42 extraction and 4 stdout checks,
along with all existing functional and race-test stages, for image
`f63312b5cf385ee88a44aeceee205636f04e3100ab56317323dc41fc9347e8a0`.
See [the immutable unbundle report](../reports/COMPARISON-unbundle.md).
No new performance was measured for that CLI-only revision.

## Remaining boundaries

Extraction confines archive paths to the specified output root, including checks
against escaping pre-existing symlinks. Native can write outside the root when
its selected lowest path and another module/static path have different parents.
Go rejects that condition instead. Shared redirect sources, unsupported metadata,
malformed paths and invalid versions produce errors; native may panic or leave
partial output for some malformed inputs. These are not claimed as equivalent
successful extraction cases. Full legacy metadata/VFS migration for execution,
all workspace/package layouts and full native error formatting remain open.
