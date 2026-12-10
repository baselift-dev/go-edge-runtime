# Go Edge Runtime

[English](README.md)

用 Go 实现 Supabase Edge Runtime 的 HTTP 服务、Worker 管理、进程监管与工具链，
通过独立的 **Deno 2.1.4 / V8 进程**执行现有 JavaScript、TypeScript、WebAssembly 函数。
Go 服务不会将原生 Rust `edge-runtime` 作为后端。

**当前仍在重写中，尚未实现原生全部功能对齐。**
完整验收范围与缺口见 [COMPATIBILITY.md](docs/COMPATIBILITY.md)。
已有测试通过只证明已覆盖的场景。

## 启动 Docker 对照环境

```bash
RUN_BENCHMARK=1 scripts/verify.sh
```

脚本首先从固定版本的上游源码构建带有 [inspector、资源和初始化扩展](engine/README.md)的独立
Deno 引擎。首次源码编译可能需要数十分钟和数 GiB 可用磁盘。直接构建镜像时，先执行
`bash scripts/build_engine.sh`，再执行 `docker build -t go-edge-runtime:local .`。

- Go：`http://127.0.0.1:19080/hello`
- 原生：`http://127.0.0.1:19081/hello`
- 临时 S3 测试端点：`http://127.0.0.1:19082`
- 健康检查：`/_internal/health`
- 运行指标：`/_internal/metric`

健康和指标路由由两边共用的主函数实现。两边挂载相同的 `integration/functions`，
各限制为 2 CPU、1 GiB 内存、256 个 PID。镜像摘要固定在 [compose.yaml](compose.yaml)。
源码基线为 `v1.76.2-1-gc662d97`，实际对照镜像为 `v1.76.2`，二者不是同一提交。
使用 `docker compose down` 停止本项目的对照容器。
验证脚本还会启动固定版本的 MinIO `s3` profile，建立两个专用测试桶，并对两边运行
相同的文件系统用例。测试不会连接 AWS。

## 本地运行

需要 Linux、Go 1.24+、C 编译器与 Deno **2.1.4**。
本地推理还需要 Microsoft ONNX Runtime **1.20.1**；Docker 已包含对应 CPU 库和系统 CA 证书。

User Worker 需要对应版本的补丁版 Deno standalone 引擎；Docker 包含独立定制引擎及
CLI，并校验 SHA-256。本地运行时先执行 `bash scripts/build_engine.sh`，再设置
`DENO_COMPILE_CACHE="$PWD/.cache/denort-resources-v5-runtime"`。启动会拒绝原版或旧版归档，
因为它们缺少精确的模块初始化边界。

```bash
go build -o bin/edge-runtime ./cmd/edge-runtime
bin/edge-runtime start --main-service ./integration/functions/hello --port 9000
```

`start --help` 列出目前支持的参数。主函数可以使用原生的
`EdgeRuntime.userWorkers.create(options)` 与 `worker.fetch(req)` API。
示例路由位于 `integration/functions/main/index.ts`，其中 `/app/functions` 是 Docker
容器内路径；上面的本地命令直接运行 hello 函数，不依赖该路由。

全局 `--verbose`/`-v`、`--quiet`/`-q` 与 `--log-source` 可放在子命令之前或之后。
Quiet 过滤宿主日志，主函数和事件函数的 console 输出仍然保留；配置事件 Worker 后，
用户函数的 console 日志发送到事件 Worker。其余差异见 [CLI 兼容性审计](docs/CLI_COMPATIBILITY.md)。

[options v2 快照](reports/COMPARISON-options-v2.md) 记录了最新完整功能回归及三轮 Docker 性能对比，
包含嵌套选项、命名空间隔离、S3 重试与大数限流期限修复。[BYONM 版本快照](reports/COMPARISON-byonm.md) 记录了已通过的打包与执行完整回归，其中包含 CLI 解包和标准输出检查。

`bundle --output -` 将 ESZIP 写到标准输出。`unbundle --eszip archive.eszip`
默认解到当前目录，保留无关文件并覆盖同名文件；可用 `--output` 指定其他目录。
源码、静态资源、BYONM 导出和旧版归档的证据见 [CLI 解包说明](docs/UNBUNDLE.md)。
旧版归档检查使用已提供的原生相邻仓库，也可通过探测脚本的 `--legacy-root` 指定样本目录。

BYONM 归档支持本地包、作用域 import map、工作区导出和包资源读取。
Go 打包器把独立 Deno 编译器的 VFS 和解析元数据转换为 ESZIP。
[BYONM 契约](docs/BYONM.md) 记录了离线生产/消费对照与剩余边界；完整验证命令
也会在下载服务器关闭后，执行包含远程模块的归档。

Docker 引擎通过私有共享映射提供隔离区 CPU 和 V8 分配统计，Go 负责模块启动及运行期预算监管。
[资源契约](docs/RESOURCES.md) 记录已验证的调度行为、完整内存检查字段、异常 CPU 计量、
HTTP 监听前的清理行为，以及剩余计时与长错误文本边界。

同一引擎还为用户模块初始求值提供私有、单次使用的边界。静态依赖、顶层 await、
WebCrypto、data URL、网络与计时器已有原生/Go Docker 对照；用户代码执行前会删除私有
回调。详见[运行时初始化契约](docs/RUNTIME_INITIALIZATION.md)。

Worker 模块控制现已保留原生 `noNpm` 语义：它关闭 `package.json` 自动发现，但不会
禁用显式 `npm:` 导入。`allowRemoteModules` 以及出站 `allow_net` 的全开放、指定主机、
拒绝场景已有 Docker 配对矩阵。全拒绝模式仍为带认证的引擎回环通信保留访问权限；这是
[模块与网络控制](docs/MODULE_CONTROLS.md)中记录的架构差异。

Go 进程负责 HTTP/TLS 监听、带认证的本地控制接口、Worker 复用、流式代理、资源监管
和退出。主函数、事件函数、用户函数分别运行在不同的引擎进程中。
内置 JavaScript 适配层连接 Deno 服务 API 和 Supabase 命名空间。

TCP 和 TLS 入口支持 HTTP/1.1 及显式 HTTP/2 prior knowledge。TLS ALPN、函数 URL
及 keepalive 退出行为按固定版本原生运行时对齐；慢上传与主/用户 Worker 响应空闲边界已有
HTTP/TLS 配对矩阵，详见[网络兼容性](docs/NETWORKING.md)和[请求超时](docs/REQUEST_TIMEOUTS.md)。
实验性 keepalive 退出比例接受 0..95，并共用总退出期限。

启动 User Worker 前，Go 调用独立 Deno 编译器保存已声明的模块依赖图，编译时不执行
应用代码；生成的 import map 禁止回退读取原始宿主文件。已声明的本地和远程模块使用快照，
图外 file/HTTP/blob 导入失败，动态 data URL 仍可使用。这会增加冷启动时间和磁盘占用。
主函数和事件函数目前仍使用 Deno CLI 加载器；更完整的 Node
加载器隔离仍待完成。

Docker 支持 `--inspect[=IP:PORT]`、`--inspect-wait[=IP:PORT]` 和
`--inspect-brk[=IP:PORT]`，加上 `--inspect-main` 可调试主 Worker。Go 提供
`/json/list`、`/json/version` 和 CDP WebSocket。启动断点停在运行时初始化之后、
首个应用依赖执行之前。等待调试器的 Worker 可以先创建，HTTP 请求则等待函数开始服务。
受支持的用户 Worker 调试模式必须通过 Unix socketpair 完成私有 v5 transcript，并由引擎关闭端点
产生 EOF，Go 才会发送 bootstrap 配置并发布目标。生产 Go 二进制还嵌入精确的引擎与 CLI
摘要，因此替换旧二进制并自签 manifest 无法通过检查。CommonJS 用户函数通过精确摘要绑定的
patched CLI fallback，并完成同一套 socket、EOF 与 stdin 门禁协议。Docker 门禁使用包边界
CommonJS `index.js` 做原生/Go 严格对比；启用 Inspector 时，固定的原生 v1.76.2 会拒绝
以 `.cjs` 作为 `main` 的用户 Worker 包，Go 修复了该缺陷，因此门禁分别要求原生精确的
500/结构化 BootFailure 证据，以及 Go 成功的 CDP 会话和响应。Linux 无法通过
`/proc/<pid>/fd` 重新打开 socket；required owner policy 下，由绑定摘要的引擎先关闭
dumpable、清空附加组、自降权到 UID/GID 65532，再次关闭 dumpable 并确认无能力，随后才发送证明。
引擎在降权前还会启用并验证 `no_new_privs`，阻止后续 exec 通过 setuid 或文件能力重新提权。
事件 Worker 不会暴露调试目标。完整的调试资源和生命周期等价性仍在验证，详见
[CLI 兼容性](docs/CLI_COMPATIBILITY.md)。

对于默认权限、不含 npm/远程导入和自定义配置的本地模块图，Go 通过有容量上限的内存索引
复用不可变的编译产物。每次复用都会检查源码内容和配置文件是否变化；每个 Worker 仍启动
独立进程并使用自己的临时目录。`noModuleCache` 和 `--disable-module-cache` 会跳过
该缓存，其他模块图单独编译。淘汰缓存只删除缓存持有的链接，不影响正在运行的 Worker。

用户函数仅获得主函数明确传入的环境变量；子进程与 FFI 调用由引擎权限限制。
内部转发认证信息不会传给 Deno HTTP 函数。当前隔离和资源计量方式尚不能宣称与
原生 V8 isolate 完全等价，具体边界见兼容性文档。

主目录已合入[命名空间修复](docs/NAMESPACES.md)与[嵌套 WorkerOptions 转换](docs/WORKER_OPTIONS.md)。
独立副本检查已通过。首轮 worker-api 完整回归因原生取消响应竞争而停止，失败记录已保留。
S3/context 转换与大数限流期限修复已通过 options v2 完整回归；60 个性能样本均无响应错误，
Go 吞吐为原生的 0.33～0.95 倍。当前已验证镜像还包含[旧式连接隔离](docs/LEGACY_NETWORK.md)、
[私有宿主通信](docs/PRIVATE_TRANSPORT.md)、[临时文件配额修复](docs/TMP_QUOTA.md)、
[宿主内存回收](docs/HOST_MEMORY.md)、[精确初始化边界](docs/RUNTIME_INITIALIZATION.md)
与[请求超时边界](docs/REQUEST_TIMEOUTS.md)。
第二次完整门禁通过 37 个功能阶段和启动对比后，
旧 Go 镜像在性能采样中被 OOM 杀死；其 56/60 个部分样本无效。最终内存候选已通过
101/101 配对核心用例、全包 race 和 30/30 同序稳定性样本。当前镜像
`sha256:c14040035ae6f04b6260ef2953517f7a3eaef87ad24746fa9f7fdd8f75b21335`
通过全部 42 个阶段、101/101 核心用例、18/18 初始化用例、22/22 个模块控制观察
（包括 `allow_all`）、40/40 个等价请求超时观察和 4 个缺陷/修正观察，以及全包 race
测试与 60 个交替性能样本；0 响应错误且未 OOM。本组负载的 Go/原生吞吐中位比为
0.37～0.96，详见[当前冻结报告](reports/COMPARISON-allow-all.md)。
完整隔离与原生功能对齐仍未完成。

## ESZIP

```bash
bin/edge-runtime bundle --entrypoint ./integration/functions/hello/index.ts \
  --output hello.eszip --checksum sha256
bin/edge-runtime start --main-service ./hello.eszip
bin/edge-runtime unbundle --eszip ./hello.eszip --output ./unbundled
```

Go 实现 ESZIP v2 容器格式、无校验/SHA-256/XXH3 校验、安全解包和原生 v2 入口元数据；
依赖图与转译由独立 Deno 引擎处理，编译阶段不执行函数模块。Go 负责 ESZIP 封装与提取；简单模块包已执行双向交叉测试。
已实现 managed npm 快照与包文件的打包、提取和离线加载，包括传递依赖与多个根版本。
User Worker 已支持包内资源读取、路径元数据、只读文件句柄与虚拟 file:// fetch。
原生包文件句柄的偏移/EOF 问题以及 bare require 错误类型差异单独记录在[已知差异](reports/known-differences.json)中。
peer context、完整 BYONM/workspace 元数据、完整包文件 API 和部分打包参数仍未完成。
公开的 `unbundle` 将源码和静态资源导出到指定目录，不生成运行时 import map。

`bundle --static 'path/**/*.txt'` 可以打包静态资源，资源内容与编译后的代码分开保存。
文本/二进制资源、相对路径和 file URL 读取、npm 与静态资源混合包，已在断网且无函数源码挂载的
User Worker 中通过双向生产端/运行端交叉验证。特殊文件名、全部 glob 变体及完整原生元数据仍需扩大验证。

## OpenTelemetry

Go 通过 OTLP HTTP JSON 或 Protobuf 导出应用 trace、指标和日志。
`--enable-otel` 启用 main/event 的 tracing；User Worker 使用包含 snake_case 字段的
`otelConfig`。现有函数通过独立 Deno 中的 provider 使用 OpenTelemetry API。
原生引擎内部 span、完整 exporter 行为和部分自动插桩仍未完成。
原生 Capture 模式会崩溃，Go 修复此问题并单独记录行为差异。
详见[配置、已执行验证及范围限制](docs/TELEMETRY.md)。

User Worker 的 `EdgeRuntime.waitUntil` 返回原参数，不触发 thenable 或 Promise species
访问；未处理的拒绝仍会终止 Worker，正常退出会等待未完成任务。原生对已完成、重复及代理
Promise 的保留缺陷已修复并单独记录，详见[后台任务兼容性](docs/WAIT_UNTIL.md)。

创建 Worker 时，Go 控制请求之前会转换原生标量参数、环境变量元组和 u64 预算。
有效的大数墙钟预算不会提前过期；原生最大 u64 CPU 预算溢出缺陷单独记录。
嵌套参数转换仍未完全对齐，详见[参数契约与验证证据](docs/WORKER_OPTIONS.md)。

## 本地 AI 和 ONNX

Go 主进程直接调用独立的 Microsoft ONNX Runtime C API。函数可以通过
`globalThis[Symbol.for("onnxruntime")]` 使用张量和模型会话，或通过
`new Supabase.ai.Session("gte-small")` 生成向量。内置模型采用 WordPiece/Bert
分词，截断到最多 512 token，至少补齐到 128 token，支持按 attention mask 求均值
以及可选的 L2 归一化。下载模型需要网络。外部 Ollama/OpenAI 兼容推理接口仍可用。

模型和分词器使用带校验和的磁盘缓存，目录由 `EXT_AI_CACHE_DIR` 指定，默认使用
系统用户缓存目录；缓存损坏后会重新下载。加载模型的 Worker 持有对应会话，主 Worker
可以调用 `await EdgeRuntime.ai.tryCleanupUnusedSession()` 清理已无 Worker 持有的会话，
返回值为 bigint。

本地构建时安装固定版本的上游 CPU 库，并设置路径：

```bash
scripts/install_onnx.sh "$(uname -m)" "$PWD/.cache/onnx"
export ONNXRUNTIME_LIB="$PWD/.cache/onnx/lib/libonnxruntime.so.1.20.1"
CGO_ENABLED=1 go build -o bin/edge-runtime ./cmd/edge-runtime
```

`CGO_ENABLED=0` 构建支持函数服务，但会明确拒绝本地 ONNX 推理。
设置 `TEST_ONNX_LIB` 可运行真实 ONNX 单元测试；Docker 会运行这些测试并对比原生函数接口。
推理完成后会把线程 CPU 时间计入调用 Worker 的 CPU 限额，GTE 分词和池化也在计费范围内。
完整 URL 规范化、大模型/GPU 支持，以及资源和生命周期行为仍需继续对齐，详见兼容性文档。

## S3 文件系统

主 Worker 创建用户 Worker 时，可以传入原生结构的 `s3FsConfig`，包含 `endpointUrl`、
`region`、`forcePathStyle` 和 `credentials`。函数随后通过 Deno 或 Node 文件 API 访问
`/s3/<bucket>/<key>`。凭证留在 Go 主进程，执行引擎只获得带认证的文件系统调用通道。

Go 后端已实现目录标记、读取句柄、复制/删除/stat、分段上传、后台关闭和初始化阶段的
同步文件 API。私有 Deno 线程承接同步调用，用户函数仍不暴露 Worker 或共享内存 API；
普通 Worker 不会创建这个辅助线程。与原生一致，`sync()` 等待已上传分段，最终对象在
关闭时提交。原生镜像存在关闭后立即读取早于后台任务登记的现象，最终对象用例会先让出
执行再读取。错误、重试、权限和关闭时序仍需扩大验证，详见 [COMPATIBILITY.md](docs/COMPATIBILITY.md)。

## 验证与性能

```bash
TEST_DENO_BIN="$(command -v deno)" go test -race ./...
go vet ./...
go build -o .cache/bin/bench ./cmd/bench
python3 scripts/benchmark.py --rounds 3 --duration 10s
```

真实引擎测试需要设置 `TEST_DENO_BIN` 和补丁版 `DENO_COMPILE_CACHE`；未设置前者时，
依赖真实引擎的 Go 测试会明确跳过。
Docker 功能套件同时检查预期行为和两边响应，包含流式到达时间及 WebSocket 帧验证。
Go 测试还覆盖并发创建、失败恢复、环境隔离、控制接口认证、流式响应与空闲超时，
以及 ESZIP 损坏和路径越界。新增用例覆盖原生运行时标识、进程操作模拟、
文件 API 限制、静态资源快照、临时文件配额、外部 AI 推理和共享出站 trace 预算。
报告保留完整 HTTP 观测结果、镜像 ID 和源码哈希。

报告及原始结果：

- [完整对照报告](reports/COMPARISON.md)
- [已归档的网络版本验证与 60 样本性能报告](reports/COMPARISON-network.md)
- [函数功能对照](reports/functional.json)
- [Docker 事件/TLS/ESZIP](reports/operations.json)
- [性能采样](reports/performance.json)
- [临时配额缺陷与修复边界](docs/TMP_QUOTA.md)
- [宿主内存 OOM 与回收证据](docs/HOST_MEMORY.md)

性能脚本逐请求校验响应，交替测试两种实现，每种负载各采样三轮。
热调用测试在两边关闭用户 Worker 的 CPU/生命周期限制，以避免定期回收干扰稳定吞吐；
Docker 配额保持启用。冷调用包含空闲 Worker 清理。
测试宿主机还运行其他容器，因此结果不能直接视为生产容量或 SLO。
已归档的 networking 性能版本仍采用进程 CPU 监管；当前 Docker 引擎已改为隔离区活跃执行计时。
新版性能必须以它自己的完整验证和采样结果为准。
## 全栈功能对比与 10 小时 soak（对照 edge-runtime v1.76.2，2026-11）

**环境。** 在一台共享的 16 vCPU / 30 GiB 主机上用两套 Docker Compose 栈服务同样的两个项目、同样的网关路由（`/p/<项目>/{auth,rest,storage,realtime,functions}/v1`）：一套由 Go 组件构成，一套由上游镜像构成（GoTrue v2.189.0、PostgREST v12.2.3、storage-api 1.73.0、Realtime v2.111.1、edge-runtime v1.76.2；上游只支持单项目的组件每项目一个进程）。两套栈使用同一个 PostgreSQL 镜像（supabase/postgres 17.6.1）、同一份租户初始化和测试数据、同样的按项目派生的 JWT 密钥。功能套件每项目 331 项检查（supabase-js 2.108、原始 HTTP 与 WebSocket、AWS S3 SDK、TUS 1.0.0），在 10 小时 soak 之前、期间每 30 分钟、之后各跑一遍；每项检查记录一份观察值（状态码、错误码、响应结构），逐项对比两套栈。Soak 对两套栈施加相同的闭环负载（每套约 340 次操作/秒、共 1,220 万次：REST 增删改查与 RPC、Storage 上传/下载/签名地址/删除、回调 REST 的函数、Realtime 变更事件与广播，以及约每 10 秒轮一遍其余接口）。下文延迟为经网关的客户端侧数值，未注明处为 p50，两个项目合计。

**功能。** 每项目 27 项 Functions 检查，经由平台风格的 main 服务（JWT 校验、启用开关、按请求头选版本、按函数的环境变量与密钥引用）：用调用者令牌回调 REST 的函数、接受 anon key、拒绝缺失/篡改/过期的 JWT、`verify_jwt=false`、禁用/未知/非法名称的函数、无令牌的 CORS 预检、supabase-js 的各 HTTP 方法、子路径与查询串、文本/表单/二进制/multipart 请求体、状态码与响应头（含 204 与 HEAD）、处理函数抛错/拒绝/自定义错误响应、分块到达的 SSE、4 MiB 请求与响应、WebSocket 升级、响应后继续执行的 `EdgeRuntime.waitUntil`、20 个并发调用，以及 64 MB / 3 s 函数的 CPU、内存和墙钟限制。27 项全部通过；26 项观察值与上游逐项一致，1 项（函数读取令牌里由共享 Auth 加入的 `project_ref` 声明）只适用于本栈。多次运行中看到的唯一行为差异：被 worker 超时终止的请求本运行时稳定返回 500，上游视运行不同返回 500 或 503。

本轮修复（2026-11-07）：每个编译出的用户 worker 可执行文件内嵌引擎（约 137 MiB），而编译产物缓存上限是 768 MiB，一个容器服务超过五个函数时几乎每次冷启动都会淘汰并重新编译一个（1.0–1.6 s）。上限现在可配置：`GO_EDGE_COMPILED_CACHE_MAX_MIB` 与 `GO_EDGE_COMPILED_CACHE_MAX_ENTRIES`（默认值不变）；按每个函数 137 MiB 估算容器服务的函数数来设置。本次对比用的是 4096 MiB / 32。

**性能。** 10 小时内 1,187,733 次热函数（回调 REST）调用和 4,426 遍其余函数（上游栈 6,200 遍，差距就是下文修复的冷启动耗时）；冷启动数据取自修复后的 1 小时复测：

| 指标 | go-edge-runtime | edge-runtime v1.76.2 |
|---|---:|---:|
| 热函数（回调 REST）p50 / p95 / p99 | 9.9 / 15.1 / 24.4 ms | 8.5 / 12.5 / 18.3 ms |
| 冷启动，9 个函数轮转、各间隔 33 s | 14–60 ms（修复前 1.0–1.6 s） | 29–30 ms |
| 低频函数（约每 10 s 一次）p95 | 24–90 ms（修复前 1.4–1.6 s） | 43–48 ms |
| 在两个版本间交替的函数 p50 | 58 ms（每个版本是独立的服务，其 worker 在下一次调用前已退役，几乎每次都是冷启动） | 8.9 ms |
| SSE 函数（5 条事件、间隔 100 ms）p50 | 158 ms | 157 ms |
| `waitUntil` 函数（800 ms 后台任务）p50 | 1,019 ms | 1,019 ms |
| CPU，两个容器（单核 = 100%） | 32%（修复前 42%） | 16% |
| 每容器内存 | 0.8–0.9 GiB（缓存 13 个可执行文件，受缓存上限约束；修复前约 400 MiB，因为缓存一直在淘汰） | 450 → 690 MiB，约每小时 +20 MiB |
| 不重试的 main 服务把 `WorkerAlreadyRetired` 答成 500，10 小时 | 53 次 | 16 次 |

本运行时在墙钟限制的一半（默认 60 s 时为每 30 s）退役 worker；恰好此刻到达的请求会收到可重试的 `WorkerAlreadyRetired` 错误，上游也会抛出同样的错误，需要 main 服务重试（上游的示例 main 服务会重试）。换成带重试的 main 服务后，1 小时复测里两个运行时的此类失败都为 0。冷启动剩余的成本是引擎进程启动加引导，15–60 ms，上游进程内 isolate 约 30 ms。

