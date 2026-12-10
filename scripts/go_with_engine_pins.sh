#!/bin/sh
set -eu

real_go=${GO_EDGE_REAL_GO:-/usr/local/go/bin/go-real}
case "${1:-}" in
  build|install|run|test)
    command=$1
    shift
    case "$(uname -m)" in
      x86_64|amd64) engine_arch=x86_64 ;;
      aarch64|arm64) engine_arch=aarch64 ;;
      *) printf 'unsupported engine test architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
    esac
    engine_cache=${DENO_COMPILE_CACHE:-/deno-compile-cache}
    archive="$engine_cache/dl/release/v2.1.4/denort-${engine_arch}-unknown-linux-gnu.zip"
    cli="$engine_cache/deno"
    test -f "$archive" && test -f "$cli"
    archive_sha=$(sha256sum "$archive")
    archive_sha=${archive_sha%% *}
    cli_sha=$(sha256sum "$cli")
    cli_sha=${cli_sha%% *}
    test "${#archive_sha}" = 64 && test "${#cli_sha}" = 64
    pins="-X github.com/zhangjunzhao/go-edge-runtime/internal/runtime.builtInspectorArchiveSHA256=$archive_sha -X github.com/zhangjunzhao/go-edge-runtime/internal/runtime.builtInspectorCLISHA256=$cli_sha"
    if [ "$command" = test ]; then
      export GO_EDGE_TEST_REQUIRE_ENGINE_PINS=1
    fi
    exec "$real_go" "$command" -ldflags="$pins" "$@"
    ;;
  *) exec "$real_go" "$@" ;;
esac
