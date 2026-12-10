#!/usr/bin/env bash
set -euo pipefail
expected_path=/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin
[[ ${PATH-} == "$expected_path" \
  && ${DOCKER_HOST-} == unix:///var/run/docker.sock ]] || {
  printf 'formal engine build environment contract is invalid\n' >&2
  exit 2
}
cd "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")/.."
invalid_buildx_state() {
  printf 'formal engine build Buildx state contract is invalid\n' >&2
  exit 2
}
buildx_config=${BUILDX_CONFIG-}
[[ ${HOME-} == /usr/share/empty \
  && ${DOCKER_CONFIG-} == /usr/share/empty \
  && ${BUILDX_BUILDER-} == default \
  && $buildx_config == /* \
  && "$buildx_config" =~ /\.go-edge-buildx-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}-[0-9a-f]{64}$ \
  && -d "$buildx_config" && ! -L "$buildx_config" \
  && -O "$buildx_config" ]] || invalid_buildx_state
[[ "$buildx_config" =~ /\.go-edge-buildx-([0-9]{8}T[0-9]{6}Z-[0-9a-f]{12})-([0-9a-f]{64})$ ]] \
  || invalid_buildx_state
buildx_run_id=${BASH_REMATCH[1]}
buildx_suffix=${BASH_REMATCH[2]}
read -r expected_buildx_suffix _ < <(
  printf 'go-edge-release-buildx-v1\0%s' "$buildx_run_id" \
    | /usr/bin/sha256sum
)
[[ "$buildx_suffix" == "$expected_buildx_suffix" ]] || invalid_buildx_state
buildx_parent=$(/usr/bin/dirname -- "$buildx_config") || invalid_buildx_state
buildx_real=$(/usr/bin/readlink -f -- "$buildx_config") || invalid_buildx_state
buildx_owner_mode=$(/usr/bin/stat --format='%u:%a' -- "$buildx_config") \
  || invalid_buildx_state
shopt -s nullglob dotglob
buildx_initial_entries=("$buildx_config"/*)
shopt -u nullglob dotglob
[[ "$buildx_parent" == "$PWD/reports" \
  && "$buildx_real" == "$buildx_config" \
  && "$buildx_owner_mode" == "$EUID:700" \
  && ${#buildx_initial_entries[@]} -eq 0 ]] || invalid_buildx_state
while IFS='=' read -r name _; do
  case "$name" in
  BUILDX_CONFIG|BUILDX_BUILDER) ;;
  BUILDX_*|BUILDKIT_*)
    printf 'formal engine build rejects ambient %s\n' "$name" >&2
    exit 2
    ;;
  esac
done < <(/usr/bin/env)
[[ ! -v DOCKER_BUILDKIT ]] || {
  printf 'formal engine build rejects ambient DOCKER_BUILDKIT\n' >&2
  exit 2
}
release_python=(/usr/bin/python3 -S -B -s -X pycache_prefix=/dev/null)
docker_cli=(/usr/bin/docker --host unix:///var/run/docker.sock --config /usr/share/empty)
mkdir -p .cache reports
exec 9>.cache/engine-build.lock
flock 9
engine_cache="$PWD/.cache/denort-resources-v5-runtime"
engine_image="go-edge-deno-engine:2.1.4-resources-v5"
if ! "${release_python[@]}" engine/package.py check --cache "$engine_cache"; then
  archive="$PWD/.cache/deno-v2.1.4-source.tar.gz"
  expected=218346a11671b858ec4c5e6202d489ce66ea11bcf131af2f803f3bf37d97330a
  if [[ ! -f "$archive" ]]; then
    curl --fail --location --retry 3 https://codeload.github.com/denoland/deno/tar.gz/refs/tags/v2.1.4 --output "$archive.download"
    mv "$archive.download" "$archive"
  fi
  printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
  engine_source="$PWD/.cache/deno-source/deno-2.1.4"
  mkdir -p .cache/deno-source .cache/denort-cargo .cache/denort-target .cache/denort-custom
  # Re-extract the verified source. Cargo outputs live outside this directory.
  rm -rf "$engine_source"
  tar -xzf "$archive" -C .cache/deno-source
  git -C "$engine_source" apply "$PWD/engine/deno-inspector.patch"
  git -C "$engine_source" apply "$PWD/engine/deno-runtime-init.patch"
  git -C "$engine_source" apply "$PWD/engine/deno-native-frame.patch"
  git -C "$engine_source" apply "$PWD/engine/deno-node-hash.patch"
  git -C "$engine_source" apply "$PWD/engine/deno-node-globals.patch"
  builder_ref=go-edge-denort-builder:local
  "${docker_cli[@]}" build -f engine/Dockerfile.builder -t "$builder_ref" engine
  builder_id="$("${docker_cli[@]}" image inspect "$builder_ref" --format '{{.Id}}')"
  if [[ ! "$builder_id" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    printf 'builder image did not resolve to a complete immutable ID: %s\n' "$builder_id" >&2
    exit 1
  fi
  "${docker_cli[@]}" run --rm --name go-edge-engine-build --cpus 2 --memory 6g --pids-limit 512 \
    -e CARGO_BUILD_JOBS=2 -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/build \
    -e 'RUSTFLAGS=--cfg tokio_unstable -C linker=clang -C link-arg=-fuse-ld=lld' \
    -v "$engine_source:/src" -v "$PWD/.cache/denort-cargo:/cargo" \
    -v "$PWD/.cache/denort-target:/build" -v "$PWD/.cache/denort-custom:/out" \
    -v "$PWD/engine/build-in-container.sh:/build-engine.sh:ro" \
    -v "$PWD/engine/deno-core-runtime-init.patch:/deno-core-runtime-init.patch:ro" \
    "$builder_id" bash /build-engine.sh 2>&1 | tee reports/engine-build.log
  "${release_python[@]}" engine/package.py package --cache "$engine_cache" --binaries .cache/denort-custom \
    --source "$engine_source" --builder "$builder_id" > reports/engine-build-manifest.json
fi
cp "$engine_cache/dl/release/v2.1.4/go-edge-engine.json" reports/engine-build-manifest.json
"${docker_cli[@]}" build -f engine/Dockerfile.package -t "$engine_image" "$engine_cache"
