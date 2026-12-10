FROM go-edge-deno-engine:2.1.4-resources-v5 AS independent-engine

FROM golang:1.24.7-bookworm@sha256:b8bae5bd9ba9b1f89b635c91c24cc75cea335a16fb5076310f38566fc674b1ec AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY scripts/install_onnx.sh /install_onnx.sh
RUN /install_onnx.sh "$(uname -m)" /onnx
COPY --from=independent-engine /deno-compile-cache /deno-compile-cache
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,id=go-edge-runtime-go-build,target=/root/.cache/go-build \
    case "$(go env GOARCH)" in amd64) engine_arch=x86_64 ;; arm64) engine_arch=aarch64 ;; *) exit 1 ;; esac && \
    engine_archive="/deno-compile-cache/dl/release/v2.1.4/denort-${engine_arch}-unknown-linux-gnu.zip" && \
    archive_sha="$(sha256sum "$engine_archive" | cut -d ' ' -f 1)" && \
    cli_sha="$(sha256sum /deno-compile-cache/deno | cut -d ' ' -f 1)" && \
    test "${#archive_sha}" = 64 && test "${#cli_sha}" = 64 && \
    CGO_ENABLED=1 go build -trimpath \
      -ldflags="-s -w -X github.com/zhangjunzhao/go-edge-runtime/internal/runtime.builtInspectorArchiveSHA256=$archive_sha -X github.com/zhangjunzhao/go-edge-runtime/internal/runtime.builtInspectorCLISHA256=$cli_sha" \
      -o /edge-runtime ./cmd/edge-runtime

FROM builder AS test
RUN mv /usr/local/go/bin/go /usr/local/go/bin/go-real
COPY scripts/go_with_engine_pins.sh /usr/local/go/bin/go
RUN chmod 0755 /usr/local/go/bin/go
ENV GO_EDGE_REAL_GO=/usr/local/go/bin/go-real
COPY integration/functions/onnx/models ./integration/functions/onnx/models
COPY integration/functions/bridge-isolation ./integration/functions/bridge-isolation
ENV TEST_ONNX_LIB=/onnx/lib/libonnxruntime.so.1.20.1
COPY --from=denoland/deno:2.1.4@sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34 /usr/bin/deno /usr/bin/deno
ENV TEST_DENO_BIN=/usr/bin/deno
ENV DENO_COMPILE_CACHE=/deno-compile-cache
ENV TEST_DENO_INSPECTOR_CACHE=/deno-compile-cache
CMD ["go", "test", "-race", "./..."]

FROM denoland/deno:2.1.4@sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/* \
    && printf 'edge-worker:x:65532:65532::/nonexistent:/usr/sbin/nologin\n' >> /etc/passwd \
    && printf 'edge-worker:x:65532:\n' >> /etc/group
COPY --from=builder /edge-runtime /usr/local/bin/edge-runtime
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /onnx/lib /usr/local/lib/onnx
COPY --from=builder /onnx/LICENSE /onnx/ThirdPartyNotices.txt /usr/share/licenses/onnxruntime/
COPY --from=builder /deno-compile-cache /deno-compile-cache
COPY --from=independent-engine /usr/share/licenses/go-edge-deno /usr/share/licenses/go-edge-deno
COPY internal/engine/DENO_LICENSE internal/engine/APACHE_LICENSE internal/engine/TELEMETRY_NOTICE.md /usr/share/licenses/go-edge-telemetry/
ENV ONNXRUNTIME_LIB=/usr/local/lib/onnx/libonnxruntime.so.1.20.1
ENV DENO_COMPILE_CACHE=/deno-compile-cache
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/edge-runtime"]
CMD ["start", "--main-service", "/app/functions/main"]
