#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/install_denort.sh --diagnostic-stock [ARCH] [OUTPUT_DIRECTORY]

Downloads the unmodified upstream Deno 2.1.4 standalone archive for diagnostic
comparison only. It does not install a Go Edge Runtime engine and cannot provide
standalone-inspector-v5, isolate-resources-v3, or runtime-init-v1.

Build the supported engine with:
  bash scripts/build_engine.sh
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --diagnostic-stock)
    shift
    ;;
  *)
    usage >&2
    printf '\nRefusing stock denort installation: the production runtime requires the patched v5 inspector engine.\n' >&2
    exit 64
    ;;
esac

if (($# > 2)); then
  usage >&2
  exit 64
fi

# The stock archive is useful only as a negative/diagnostic control. Keep it in
# a deliberately incompatible layout and never issue a capability manifest.
case "${1:-$(uname -m)}" in
  x86_64|amd64) arch=x86_64; digest=6be472e62ff29bd6a8d6430b48da72fae9ca39e828ad83deabb2209c854310a4 ;;
  aarch64|arm64) arch=aarch64; digest=b81a5350839427520fc600fc6e60ceb8b667c5ff07c5c4b3d2cd33799a9f100d ;;
  *) printf 'Unsupported Deno architecture: %s\n' "${1:-}" >&2; exit 1 ;;
esac

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
target="${2:-$repository_root/.cache/diagnostics/stock-denort-v2.1.4}"
case "/${target#/}/" in
  */deno-compile-cache/*|*/denort-resources-v5-runtime/*)
    printf 'Refusing diagnostic stock archive in a production engine cache: %s\n' "$target" >&2
    exit 64
    ;;
esac
mkdir -p "$target"
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
name="denort-${arch}-unknown-linux-gnu.zip"
curl --fail --location --retry 3 "https://dl.deno.land/release/v2.1.4/$name" --output "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
diagnostic_name="UNSUPPORTED-stock-$name"
install -m 0444 "$archive" "$target/$diagnostic_name"
cat > "$target/UNSUPPORTED.txt" <<'EOF'
This is an unmodified upstream Deno diagnostic artifact. It is not a supported
Go Edge Runtime engine, has no capability manifest, and must not be placed in
DENO_COMPILE_CACHE. Use scripts/build_engine.sh for the production engine.
EOF
chmod 0444 "$target/UNSUPPORTED.txt"
printf 'Installed unsupported diagnostic artifact: %s\n' "$target/$diagnostic_name"
