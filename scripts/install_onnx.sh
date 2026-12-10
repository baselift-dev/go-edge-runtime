#!/usr/bin/env bash
set -euo pipefail
# Microsoft upstream CPU engine; independent of the Supabase runtime image.
case "${1:-$(uname -m)}" in
  x86_64|amd64) arch=x64; digest=67db4dc1561f1e3fd42e619575c82c601ef89849afc7ea85a003abbac1a1a105 ;;
  aarch64|arm64) arch=aarch64; digest=ae4fedbdc8c18d688c01306b4b50c63de3445cdf2dbd720e01a2fa3810b8106a ;;
  *) printf 'Unsupported ONNX CPU architecture: %s\n' "$1" >&2; exit 1 ;;
esac
target="${2:-/onnx}"
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl --fail --location --retry 3 "https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-linux-${arch}-1.20.1.tgz" --output "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
mkdir -p "$target"
tar -xzf "$archive" --strip-components=1 -C "$target"
