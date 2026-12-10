#!/usr/bin/env bash
set -euo pipefail
rustc --version
cargo --version
clang --version
cargo fetch --locked
mapfile -t core_archives < <(find /cargo/registry/cache -type f -name 'deno_core-0.324.0.crate')
if [[ ${#core_archives[@]} -ne 1 ]]; then
  echo "expected exactly one deno_core-0.324.0 crate archive" >&2
  exit 1
fi
printf '%s  %s\n' 24503eda646f246aa6eb0f794909f9a857c8f05095fed66f36e0eaef92edce23 "${core_archives[0]}" | sha256sum -c -
core_source="/patched/deno_core-0.324.0"
rm -rf "$core_source"
mkdir -p "$(dirname "$core_source")"
tar -xzf "${core_archives[0]}" -C "$(dirname "$core_source")"
git -C "$core_source" apply /deno-core-runtime-init.patch
cargo build --locked -p deno --bin denort --bin deno --release \
  --config 'paths=["/patched/deno_core-0.324.0"]' \
  --config profile.release.lto=false \
  --config profile.release.codegen-units=16 \
  --config profile.release.incremental=false
cp /build/release/denort /build/release/deno /out/
sha256sum /out/denort /out/deno
