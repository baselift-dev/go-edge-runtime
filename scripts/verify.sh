#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

expected_path=/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin
[[ ${PATH-} == "$expected_path" \
  && ${HOME-} == /usr/share/empty \
	  && ${DOCKER_HOST-} == unix:///var/run/docker.sock \
	  && ${DOCKER_CONFIG-} == /usr/share/empty \
	  && ${BUILDX_BUILDER-} == default \
	  && ${BUILDX_CONFIG-} == /* \
  && ${PYTHONDONTWRITEBYTECODE-} == 1 \
  && ${PYTHONPYCACHEPREFIX-} == /dev/null \
  && ${PYTHONNOUSERSITE-} == 1 \
  && ${AWS_CA_BUNDLE-} == /etc/pki/tls/cert.pem \
  && ${AWS_IGNORE_CONFIGURED_ENDPOINT_URLS-} == true \
  && ${AWS_CLI_AUTO_PROMPT-} == off ]] || {
  printf 'formal verification environment contract is missing\n' >&2
  exit 2
}
invalid_buildx_state() {
  printf 'formal verification Buildx state contract is invalid\n' >&2
  exit 2
}
[[ "$BUILDX_CONFIG" =~ /\.go-edge-buildx-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}-[0-9a-f]{64}$ \
  && -d "$BUILDX_CONFIG" && ! -L "$BUILDX_CONFIG" \
  && -O "$BUILDX_CONFIG" ]] || invalid_buildx_state
[[ "$BUILDX_CONFIG" =~ /\.go-edge-buildx-([0-9]{8}T[0-9]{6}Z-[0-9a-f]{12})-([0-9a-f]{64})$ ]] \
  || invalid_buildx_state
buildx_run_id=${BASH_REMATCH[1]}
buildx_suffix=${BASH_REMATCH[2]}
read -r expected_buildx_suffix _ < <(
  printf 'go-edge-release-buildx-v1\0%s' "$buildx_run_id" \
    | /usr/bin/sha256sum
)
[[ "$buildx_suffix" == "$expected_buildx_suffix" ]] || invalid_buildx_state
buildx_parent=$(/usr/bin/dirname -- "$BUILDX_CONFIG") || invalid_buildx_state
buildx_real=$(/usr/bin/readlink -f -- "$BUILDX_CONFIG") || invalid_buildx_state
buildx_owner_mode=$(/usr/bin/stat --format='%u:%a' -- "$BUILDX_CONFIG") \
  || invalid_buildx_state
shopt -s nullglob dotglob
buildx_initial_entries=("$BUILDX_CONFIG"/*)
shopt -u nullglob dotglob
[[ "$buildx_parent" == "$PWD/reports" \
  && "$buildx_real" == "$BUILDX_CONFIG" \
  && "$buildx_owner_mode" == "$EUID:700" \
  && ${#buildx_initial_entries[@]} -eq 0 ]] || invalid_buildx_state
for variable in PYTHONPATH PYTHONHOME BASH_ENV ENV DOCKER_CONTEXT \
  DOCKER_CERT_PATH DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_API_VERSION \
	  DOCKER_CLI_PLUGIN_EXTRA_DIRS DOCKER_BUILDKIT AWS_ENDPOINT_URL AWS_CONFIG_FILE \
  AWS_SHARED_CREDENTIALS_FILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY \
  AWS_SESSION_TOKEN AWS_SECURITY_TOKEN HTTP_PROXY HTTPS_PROXY ALL_PROXY \
  NO_PROXY http_proxy https_proxy all_proxy no_proxy
do
  [[ ! -v $variable ]] || {
    printf 'formal verification rejects ambient %s\n' "$variable" >&2
    exit 2
  }
done
while IFS='=' read -r name _; do
  case "$name" in
  BUILDX_CONFIG|BUILDX_BUILDER) ;;
  BUILDX_*|BUILDKIT_*|COMPOSE_*|LD_*|XDG_*|AWS_ENDPOINT_URL_*)
    printf 'formal verification rejects ambient %s\n' "$name" >&2
    exit 2
    ;;
  esac
done < <(/usr/bin/env)

docker_cli=(/usr/bin/docker --host unix:///var/run/docker.sock --config /usr/share/empty)
release_python=(/usr/bin/python3 -S -B -s -X pycache_prefix=/dev/null)

formal_override_variables=(
  VERIFICATION_MANIFEST_PATH
  COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_PATH_SEPARATOR
  COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE COMPOSE_PROJECT_DIR
)
for variable in "${formal_override_variables[@]}"; do
  if [[ -v "$variable" ]]; then
    printf 'formal verification rejects external %s\n' "$variable" >&2
    exit 2
  fi
done

release_compose() {
  "${docker_cli[@]}" compose --project-directory "$PWD" --env-file /dev/null \
    -f "$PWD/compose.yaml" -p go-edge-parity "$@"
}

mkdir -p reports .cache/bin
unset GO_EDGE_RELEASE_IMAGE_MANIFEST GO_EDGE_GO_IMAGE GO_EDGE_NATIVE_IMAGE \
  GO_EDGE_ENGINE_IMAGE GO_EDGE_TESTS_IMAGE GO_EDGE_S3_IMAGE
go_image_ref=go-edge-runtime:local
test_image_ref=go-edge-runtime-tests:local
engine_image_ref=go-edge-deno-engine:2.1.4-resources-v5
native_image_ref=supabase/edge-runtime:v1.76.2@sha256:edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899
s3_image_ref=quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e
"${release_python[@]}" scripts/verification_manifest.py begin
trap 'result=$?; "${release_python[@]}" scripts/verification_manifest.py fail "$result"; exit "$result"' ERR

release_required=(
  setup engine-tests core nested-options core-isolation namespace-accessors
  runtime-init module-controls loopback-policy s3 s3-options s3-retry
  context-options rate-window legacy-network private-transport tmp-quota
  s3-memory s3-provider-faults operations unbundle bundle-stdio byonm
  npm-peer-context npm-peer-collision npm-registry-auth differences lifecycle
  cli cli-extra network http2-ws-extended http2-timeout-edges watcher
  request-timeouts logging main-exit cpu-zero resources prelistener inspector
  telemetry pool cleanup wait-until worker-options soft-retirement environment
  s3-longrun s3-large-delete
)

bash scripts/build_engine.sh
release_compose build go
"${docker_cli[@]}" build --target test -t "$test_image_ref" .
"${docker_cli[@]}" pull "$native_image_ref"
"${docker_cli[@]}" pull "$s3_image_ref"
"${release_python[@]}" scripts/buildx_inspect.py \
  --output reports/buildx-inspect.json
"${release_python[@]}" scripts/verification_manifest.py images \
  "go=$go_image_ref" \
  "native=$native_image_ref" \
  "engine=$engine_image_ref" \
  "tests=$test_image_ref" \
  "s3=$s3_image_ref"

# This is the build boundary. Every command below resolves the recorded journal
# to full image IDs; no tag may select executable content after this point.
export GO_EDGE_RELEASE_IMAGE_MANIFEST="$PWD/reports/verification.json"
export GO_EDGE_GO_IMAGE
GO_EDGE_GO_IMAGE=$("${release_python[@]}" scripts/release_images.py get go)
export GO_EDGE_NATIVE_IMAGE
GO_EDGE_NATIVE_IMAGE=$("${release_python[@]}" scripts/release_images.py get native)
export GO_EDGE_ENGINE_IMAGE
GO_EDGE_ENGINE_IMAGE=$("${release_python[@]}" scripts/release_images.py get engine)
export GO_EDGE_TESTS_IMAGE
GO_EDGE_TESTS_IMAGE=$("${release_python[@]}" scripts/release_images.py get tests)
export GO_EDGE_S3_IMAGE
GO_EDGE_S3_IMAGE=$("${release_python[@]}" scripts/release_images.py get s3)

assert_compose_image() {
  local service="$1" expected="$2" container actual
  container=$(release_compose --profile s3 ps -q "$service")
  [[ "$container" =~ ^[0-9a-f]{64}$ ]] || {
    printf 'compose service %s has no unique full container ID: %s\n' "$service" "$container" >&2
    return 1
  }
  actual=$("${docker_cli[@]}" inspect --format '{{.Image}}' "$container")
  [[ "$actual" == "$expected" ]] || {
    printf 'compose service %s image drifted: got %s want %s\n' "$service" "$actual" "$expected" >&2
    return 1
  }
}

release_compose --profile s3 down --remove-orphans --volumes
"${release_python[@]}" scripts/engine_image_attestation.py collect
release_compose --profile s3 up -d --no-build --pull never --force-recreate
assert_compose_image go "$GO_EDGE_GO_IMAGE"
assert_compose_image native "$GO_EDGE_NATIVE_IMAGE"
assert_compose_image s3 "$GO_EDGE_S3_IMAGE"

# Create both package producers' interoperability artifacts from identical input.
"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
  bundle --entrypoint /app/functions/hello/index.ts --output /out/hello.eszip
"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_GO_IMAGE" \
  bundle --entrypoint /app/functions/hello/index.ts --output /out/go-hello.eszip --checksum sha256
"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
  bundle --entrypoint /app/functions/decorators/index.tsx --output /out/decorators.eszip
"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_GO_IMAGE" \
  bundle --entrypoint /app/functions/decorators/index.tsx --output /out/go-decorators.eszip --checksum sha256
for fixture in npm npm-graph; do
  "${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
    -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
    bundle --entrypoint "/app/functions/$fixture/index.ts" --output "/out/native-$fixture.eszip"
  "${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
    -v "$PWD/reports:/out" "$GO_EDGE_GO_IMAGE" \
    bundle --entrypoint "/app/functions/$fixture/index.ts" --output "/out/go-$fixture.eszip" --checksum sha256
done

"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
  bundle --entrypoint /app/functions/eszip-runner/index.ts --output /out/eszip-runner.eszip
"${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
  -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
  bundle --entrypoint /app/functions/events-entrypoint/index.ts --output /out/events-entrypoint.eszip
for fixture in static-bundle static-npm; do
  archive="${fixture/static-bundle/static}"
  "${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
    -v "$PWD/reports:/out" "$GO_EDGE_NATIVE_IMAGE" \
    bundle --entrypoint "/app/functions/$fixture/index.ts" --static "/app/functions/$fixture/**/*.txt" --static "/app/functions/$fixture/**/*.bin" --output "/out/native-$archive.eszip"
  "${docker_cli[@]}" run --rm -v "$PWD/integration/functions:/app/functions:ro" \
    -v "$PWD/reports:/out" "$GO_EDGE_GO_IMAGE" \
    bundle --entrypoint "/app/functions/$fixture/index.ts" --static "/app/functions/$fixture/**/*.txt" --static "/app/functions/$fixture/**/*.bin" --output "/out/go-$archive.eszip" --checksum sha256
done

"${docker_cli[@]}" run --rm --entrypoint /usr/local/go/bin/go -v go-edge-parity-go-build:/root/.cache/go-build -e CGO_ENABLED=0 -v "$PWD/.cache/bin:/out" \
  "$GO_EDGE_TESTS_IMAGE" build -o /out/edge-probe ./cmd/probe
"${docker_cli[@]}" run --rm --entrypoint /usr/local/go/bin/go -v go-edge-parity-go-build:/root/.cache/go-build -e CGO_ENABLED=0 -v "$PWD/.cache/bin:/out" \
  "$GO_EDGE_TESTS_IMAGE" build -o /out/inspector-probe ./cmd/inspector-probe
"${docker_cli[@]}" run --rm --entrypoint /usr/local/go/bin/go -v go-edge-parity-go-build:/root/.cache/go-build -e CGO_ENABLED=0 -v "$PWD/.cache/bin:/out" \
  "$GO_EDGE_TESTS_IMAGE" build -o /out/otel-decode ./cmd/otel-decode
"${docker_cli[@]}" run --rm --network go-edge-parity_default -v go-edge-parity-go-build:/root/.cache/go-build --entrypoint /usr/local/go/bin/go "$GO_EDGE_TESTS_IMAGE" run ./cmd/s3-fixture
"${release_python[@]}" scripts/verification_manifest.py passed setup \
  buildx-inspect.json engine-build-manifest.json engine-image-attestation.json
"${release_python[@]}" scripts/verification_manifest.py stage engine-tests
"${release_python[@]}" scripts/run_engine_tests.py --image "$GO_EDGE_TESTS_IMAGE"
"${release_python[@]}" scripts/verification_manifest.py passed engine-tests \
  byonm-go-remote.eszip engine-tests.json
run_check() {
  local stage="$1" artifact="$2"
  shift 2
  "${release_python[@]}" scripts/verification_manifest.py stage "$stage"
  rm -f "reports/$artifact"
  "$@"
  "${release_python[@]}" scripts/verification_manifest.py passed "$stage" "$artifact"
}
set -E # Propagate the failure trap into run_check.
run_check core functional.json "${release_python[@]}" scripts/compare.py
"${release_python[@]}" scripts/verification_manifest.py stage nested-options
"${release_python[@]}" scripts/probe_nested_options.py
"${release_python[@]}" scripts/verification_manifest.py passed nested-options nested-options-functional.json nested-options-environment.json
"${release_python[@]}" scripts/verification_manifest.py stage core-isolation
"${release_python[@]}" scripts/probe_core_isolation.py
"${release_python[@]}" scripts/verification_manifest.py passed core-isolation core-isolation-functional.json core-isolation-environment.json
"${release_python[@]}" scripts/verification_manifest.py stage namespace-accessors
"${release_python[@]}" scripts/probe_namespace_accessors.py
"${release_python[@]}" scripts/verification_manifest.py passed namespace-accessors namespace-accessors-functional.json namespace-accessors-environment.json
"${release_python[@]}" scripts/verification_manifest.py stage runtime-init
"${release_python[@]}" scripts/probe_runtime_init.py
"${release_python[@]}" scripts/probe_runtime_init_crypto_stress.py --go-image "$GO_EDGE_GO_IMAGE"
"${release_python[@]}" scripts/verification_manifest.py passed runtime-init \
  runtime-init-functional.json runtime-init-environment.json \
  runtime-init-crypto-stress.json
"${release_python[@]}" scripts/verification_manifest.py stage module-controls
"${release_python[@]}" scripts/probe_module_controls.py
"${release_python[@]}" scripts/verification_manifest.py passed module-controls module-controls-functional.json module-controls-environment.json
"${release_python[@]}" scripts/verification_manifest.py stage loopback-policy
"${release_python[@]}" scripts/probe_loopback_policy.py --image "$GO_EDGE_GO_IMAGE"
"${release_python[@]}" scripts/verification_manifest.py passed loopback-policy loopback-policy-docker.json
run_check s3 s3-functional.json "${release_python[@]}" scripts/compare_s3.py
for probe in s3-options s3-retry context-options rate-window legacy-network private-transport tmp-quota; do
  "${release_python[@]}" scripts/verification_manifest.py stage "$probe"
  "${release_python[@]}" "scripts/probe_${probe//-/_}.py"
  "${release_python[@]}" scripts/verification_manifest.py passed "$probe" "$probe-functional.json" "$probe-environment.json"
done
run_check s3-memory s3-memory-functional.json "${release_python[@]}" scripts/probe_s3_memory.py
run_check s3-provider-faults s3-provider-faults.json "${release_python[@]}" scripts/probe_s3_provider_faults.py
run_check operations operations.json "${release_python[@]}" scripts/operations.py
run_check unbundle unbundle-functional.json "${release_python[@]}" scripts/probe_unbundle.py
run_check bundle-stdio bundle-stdio-functional.json "${release_python[@]}" scripts/probe_bundle_stdio.py
"${release_python[@]}" scripts/verification_manifest.py stage byonm
"${release_python[@]}" scripts/probe_byonm.py
byonm_artifacts=(byonm-functional.json)
for producer in native go; do
  for fixture in simple mapped packages workspace symlink visibility static; do
    byonm_artifacts+=("byonm-$producer-$fixture.eszip")
  done
done
"${release_python[@]}" scripts/verification_manifest.py passed byonm "${byonm_artifacts[@]}"
run_check npm-peer-context npm-peer-context.json "${release_python[@]}" scripts/probe_npm_peer.py
run_check npm-peer-collision npm-peer-collision.json "${release_python[@]}" scripts/probe_npm_peer_collision.py
run_check npm-registry-auth npm-registry-auth.json "${release_python[@]}" scripts/probe_npm_registry_auth.py
run_check differences known-differences.json "${release_python[@]}" scripts/known_differences.py
run_check lifecycle lifecycle-functional.json "${release_python[@]}" scripts/probe_lifecycle.py --assert-parity --output reports/lifecycle-functional.json
run_check cli cli-functional.json "${release_python[@]}" scripts/probe_cli.py
run_check cli-extra cli-extra-functional.json "${release_python[@]}" scripts/probe_cli_extra.py
run_check network network-functional.json "${release_python[@]}" scripts/probe_network.py
run_check http2-ws-extended http2-ws-extended.json "${release_python[@]}" scripts/probe_http2_ws_extended.py
run_check watcher watcher-current.json "${release_python[@]}" scripts/probe_watcher.py --go-image "$GO_EDGE_GO_IMAGE" --output reports/watcher-current.json
"${release_python[@]}" scripts/verification_manifest.py stage request-timeouts
"${release_python[@]}" scripts/probe_request_timeouts.py
"${release_python[@]}" scripts/verification_manifest.py passed request-timeouts request-timeouts-functional.json request-timeouts-environment.json
run_check logging logging-functional.json "${release_python[@]}" scripts/probe_logging.py
run_check main-exit main-exit-functional.json "${release_python[@]}" scripts/probe_main_exit.py
run_check cpu-zero cpu-zero-functional.json "${release_python[@]}" scripts/probe_cpu_zero.py
"${release_python[@]}" scripts/verification_manifest.py stage resources
"${release_python[@]}" scripts/probe_resources.py
"${release_python[@]}" scripts/verification_manifest.py passed resources resource-functional.json resource-differences.json resource-environment.json
"${release_python[@]}" scripts/verification_manifest.py stage prelistener
"${release_python[@]}" scripts/probe_prelistener.py
"${release_python[@]}" scripts/verification_manifest.py passed prelistener prelistener-functional.json prelistener-environment.json
run_check inspector inspector-functional.json "${release_python[@]}" scripts/probe_inspector.py
run_check telemetry telemetry-functional.json "${release_python[@]}" scripts/probe_telemetry.py
run_check pool pool-functional.json "${release_python[@]}" scripts/probe_pool.py
run_check cleanup cleanup-functional.json "${release_python[@]}" scripts/probe_cleanup.py
"${release_python[@]}" scripts/verification_manifest.py stage wait-until
"${release_python[@]}" scripts/probe_wait_until.py
"${release_python[@]}" scripts/verification_manifest.py passed wait-until wait-until-functional.json wait-until-differences.json
"${release_python[@]}" scripts/verification_manifest.py stage worker-options
"${release_python[@]}" scripts/probe_worker_options.py
"${release_python[@]}" scripts/verification_manifest.py passed worker-options worker-options-functional.json worker-options-differences.json
run_check soft-retirement soft-retirement-functional.json "${release_python[@]}" scripts/probe_soft_retirement.py
"${release_python[@]}" scripts/verification_manifest.py stage environment
"${release_python[@]}" scripts/environment.py
"${release_python[@]}" scripts/verification_manifest.py passed environment environment.json

# Set RUN_BENCHMARK=1 for the full three-round performance comparison.
if [[ "${RUN_BENCHMARK:-0}" == "1" ]]; then
  "${docker_cli[@]}" run --rm --entrypoint /usr/local/go/bin/go -v "$PWD/.cache/bin:/out" \
    "$GO_EDGE_TESTS_IMAGE" build -o /out/bench ./cmd/bench
  run_check startup cold-start.json "${release_python[@]}" scripts/probe_cold_start.py
  run_check benchmark performance.json "${release_python[@]}" scripts/benchmark.py --rounds 3 --duration 10s
  release_required+=(startup benchmark)
fi

# These formerly post-gate probes are release evidence. Run them before the
# manifest is finalized so stale output can never be presented as current.
"${release_python[@]}" scripts/verification_manifest.py stage http2-timeout-edges
rm -f reports/http2-timeout-edges-functional.json reports/http2-timeout-edges-environment.json
"${release_python[@]}" scripts/probe_http2_timeout_edges.py
"${release_python[@]}" scripts/verification_manifest.py passed http2-timeout-edges \
  http2-timeout-edges-functional.json http2-timeout-edges-environment.json
run_check s3-longrun s3-longrun-functional.json \
  "${release_python[@]}" scripts/probe_s3_longrun.py --iterations 120 --output reports/s3-longrun-functional.json
# This probe intentionally empties both disposable buckets, so it remains the
# final S3 stage after functional checks and any benchmark.
run_check s3-large-delete s3-large-delete.json "${release_python[@]}" scripts/probe_s3_large_delete.py

assert_compose_image go "$GO_EDGE_GO_IMAGE"
assert_compose_image native "$GO_EDGE_NATIVE_IMAGE"
assert_compose_image s3 "$GO_EDGE_S3_IMAGE"
"${release_python[@]}" scripts/verification_manifest.py finish "${release_required[@]}"
if [[ "${RUN_BENCHMARK:-0}" == "1" ]]; then "${release_python[@]}" scripts/render_report.py; fi
