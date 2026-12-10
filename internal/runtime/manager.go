package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/engine"
	"github.com/zhangjunzhao/go-edge-runtime/internal/eszip"
	"github.com/zhangjunzhao/go-edge-runtime/internal/inference"
	"github.com/zhangjunzhao/go-edge-runtime/internal/s3fs"
	"github.com/zhangjunzhao/go-edge-runtime/internal/telemetry"
)

type Worker struct {
	addressReady                           chan struct{}
	ID, Service, Kind, Token, Dir, Address string
	Options                                WorkerOptions
	cmd                                    *exec.Cmd
	inspector                              *inspectorTarget
	bootstrapInput                         io.WriteCloser
	inspectorControl                       *os.File
	done                                   chan struct{}
	ready                                  chan error
	readyOnce                              sync.Once
	stopOnce                               sync.Once
	active                                 atomic.Int64
	hostTasks                              atomic.Int64
	// listenPath is the private Unix socket the main worker's Deno.serve
	// listens on (see listenFramed); empty for other workers.
	listenPath string
	// A create call and its subsequent fetch are separate control requests.
	// Keep a short-lived lease so idle cleanup cannot retire a worker in that
	// handoff window; the lease is consumed when proxy admission begins.
	pendingAdmissions             atomic.Int64
	pendingAdmissionUntil         atomic.Int64
	lastUsed                      atomic.Int64
	retired                       atomic.Bool
	stopping                      atomic.Bool
	hardStopped                   atomic.Bool
	exitedRetired                 atomic.Bool
	mu                            sync.Mutex
	err                           error
	shutdownEvent                 map[string]any
	uncaughtMessage               string
	stats                         map[string]any
	started                       time.Time
	supervisionStart              time.Time
	baseCPU                       uint64
	cpuBaseline                   atomic.Uint64
	inferenceCPUNS                atomic.Uint64
	wallDeadline                  atomic.Pointer[time.Time]
	baseRSS                       uint64
	resources                     *resourceMeter
	bootReady                     chan struct{}
	bootOnce                      sync.Once
	addressOnce                   sync.Once
	engineMemory                  atomic.Pointer[engineMemorySample]
	serial                        chan struct{}
	proxyMu                       sync.Mutex
	proxy                         atomic.Pointer[workerProxy]
	pool                          *servicePool
	poolPermit, poolAvailable     bool
	idleCheck                     chan struct{} // protected by Manager.mu
	activityEpoch, idleCheckEpoch uint64        // protected by Manager.mu
	rateRules                     []compiledRateRule
	inferenceSessions             map[string]bool
	s3                            *s3fs.FS
	// prewarmable records that identical options may start from a standby
	// process. standby and processExited are protected by Manager.mu.
	prewarmable, standby, processExited bool
	standbyKey, standbyCacheKey         string
	standbyBinary                       string
	standbyBootstrap                    []byte
	standbyInput                        io.WriteCloser
	standbyAt                           time.Time
}

type earlyDropTombstone struct {
	id        string
	expiresAt time.Time
}

const earlyDropTombstoneLimit = 1 << 16

type Manager struct {
	Config                                                                  Config
	mu                                                                      sync.Mutex
	workers                                                                 map[string]*Worker
	earlyDropTombstones                                                     map[string]time.Time
	earlyDropOrder                                                          []earlyDropTombstone
	earlyDropHead                                                           int
	pools                                                                   map[string]*servicePool
	createReuse                                                             createReuseCache
	closing                                                                 bool
	stateDir, bootstrap, runtimeEntry, controlURL, controlToken, eventToken string
	frameURL                                                                string
	control                                                                 *http.Server
	frameListener                                                           net.Listener
	framedTransport                                                         bool
	inspector                                                               *inspectorServer
	engineFiles                                                             []string
	transport                                                               *http.Transport
	mainTransport                                                           *http.Transport
	loopback                                                                *loopbackPolicy
	telemetry                                                               *telemetry.Exporter
	telemetryConfig                                                         telemetry.Config
	rateLimits                                                              rateTable
	rateDone                                                                <-chan struct{}
	inference                                                               inference.Store
	ctx                                                                     context.Context
	cancel                                                                  context.CancelFunc
	bootCtx                                                                 context.Context
	cancelBoot                                                              context.CancelFunc
	bootWG                                                                  sync.WaitGroup
	cleanupWG                                                               sync.WaitGroup
	compiledCache                                                           compiledCache
	compileMu                                                               sync.Mutex
	compileSlot                                                             chan struct{}
	compileWaiters, activeCompiles, maxActiveCompiles                       uint64
	memoryRead                                                              func() (uint64, uint64, bool)
	pressureGate                                                            chan struct{}
	hostMemoryReclaim                                                       func()
	pidUsage                                                                func() (uint64, uint64, bool)
	pidCleanup                                                              atomic.Bool
	lastHostReclaim                                                         time.Time
	pressureDone                                                            chan struct{}
	events                                                                  *eventQueue
	closeOnce                                                               sync.Once
	received, handled, retired                                              atomic.Uint64
	workerRoundTripCount                                                    atomic.Uint64
	workerRoundTripNanos                                                    atomic.Uint64
	workerTransportResets                                                   atomic.Uint64
	framedRequests                                                          atomic.Uint64
	framedBodyRequests                                                      atomic.Uint64
	framedBodyBytes                                                         atomic.Uint64
	standbys                                                                map[string]*Worker   // protected by mu
	prewarming                                                              map[string]bool      // protected by mu
	standbySeen                                                             map[string]time.Time // protected by mu
	prewarmHits, prewarmLaunches, prewarmDiscards                           atomic.Uint64
	main                                                                    *Worker
	event                                                                   *Worker
	wg                                                                      sync.WaitGroup
}

func (w *Worker) runtimeFailure() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.uncaughtMessage
}

func (w *Worker) runtimeBooted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.runtimeBootedLocked()
}

func (w *Worker) runtimeBootedLocked() bool {
	if w.Address != "" {
		return true
	}
	select {
	case <-w.bootReady:
		return true
	default:
		return false
	}
}

func token() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func workerID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	s := hex.EncodeToString(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

func NewManager(c Config) (*Manager, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	telemetryConfig, err := telemetry.FromEnvironment(os.Getenv)
	if err != nil {
		return nil, err
	}
	var inspectorListener net.Listener
	if c.Inspect != "" {
		var err error
		inspectorListener, err = net.Listen("tcp", c.Inspect)
		if err != nil {
			return nil, err
		}
	}
	constructed := false
	defer func() {
		if !constructed && inspectorListener != nil {
			inspectorListener.Close()
		}
	}()
	parent := c.StateDir
	if parent == "" {
		parent = os.TempDir()
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "go-edge-")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{Config: c, workers: map[string]*Worker{}, earlyDropTombstones: map[string]time.Time{}, pools: map[string]*servicePool{}, stateDir: dir, bootstrap: filepath.Join(dir, "bootstrap.js"), runtimeEntry: filepath.Join(dir, "runtime-entry.js"), controlToken: token(), eventToken: token(), ctx: ctx, cancel: cancel, events: newEventQueue(), pidUsage: containerPIDsReader(os.ReadFile)}
	m.compiledCache.maxBytes, m.compiledCache.maxEntries = c.CompiledCacheMaxBytes, c.CompiledCacheMaxEntries
	m.bootCtx, m.cancelBoot = context.WithCancel(ctx)
	m.transport = &http.Transport{Proxy: nil, DialContext: engineDial(c.RequestWait), MaxIdleConns: 1024, MaxIdleConnsPerHost: 256, IdleConnTimeout: 90 * time.Second, DisableCompression: true, ResponseHeaderTimeout: c.UserIdle}
	if c.RequestBufferSize > 0 {
		m.transport.ReadBufferSize = int(c.RequestBufferSize)
		m.transport.WriteBufferSize = int(c.RequestBufferSize)
	}
	m.mainTransport = m.transport.Clone()
	m.mainTransport.ResponseHeaderTimeout = c.MainIdle
	for name, data := range map[string][]byte{"s3-worker.js": engine.S3Worker, "s3-transport.js": engine.S3Transport, "s3-filesystem.js": engine.S3FileSystem, "package-filesystem.js": engine.PackageFileSystem, "file-fetch.js": engine.FileFetch, "framed-transport.js": engine.FramedTransport} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			cancel()
			os.RemoveAll(dir)
			return nil, err
		}
	}
	for name, data := range map[string][]byte{"legacy-network.js": engine.LegacyNetwork, "worker-options.js": engine.WorkerOptions, "background.js": engine.Background, "runtime-init.js": engine.RuntimeInit, "runtime-entry.js": engine.RuntimeEntry, "telemetry.ts": engine.Telemetry, "telemetry-ops.js": engine.TelemetryOps, "telemetry-primordials.js": engine.TelemetryPrimordials, "telemetry-http.js": engine.TelemetryHTTP} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			cancel()
			os.RemoveAll(dir)
			return nil, err
		}
	}
	if err = os.WriteFile(m.bootstrap, engine.Bootstrap, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "onnx.js"), engine.ONNX, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "ai.js"), engine.AI, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "permissions.js"), engine.Permissions, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "filesystem.js"), engine.FileSystem, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "node-fs.js"), engine.NodeFS, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "node-fs-promises.js"), engine.NodeFSPromises, 0600); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	for name, data := range map[string][]byte{
		"node-loopback.js": engine.NodeLoopback,
		"node-net.js":      engine.NodeNet,
		"node-http.js":     engine.NodeHTTP,
		"node-https.js":    engine.NodeHTTPS,
		"node-tls.js":      engine.NodeTLS,
		"node-http2.js":    engine.NodeHTTP2,
	} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			cancel()
			os.RemoveAll(dir)
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".js") || strings.HasSuffix(entry.Name(), ".ts")) {
			m.engineFiles = append(m.engineFiles, entry.Name())
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	framedEnabled := os.Getenv("GO_EDGE_EXPERIMENTAL_FRAMED_TRANSPORT") == "1"
	var frameListener net.Listener
	if framedEnabled {
		frameListener, err = listenFramed(dir)
		if err != nil {
			_ = ln.Close()
			cancel()
			os.RemoveAll(dir)
			return nil, err
		}
	}
	m.controlURL = "http://" + ln.Addr().String()
	m.frameListener = frameListener
	m.frameURL = framedURL(frameListener)
	m.framedTransport = framedEnabled
	m.loopback, err = newLoopbackPolicy(c.LoopbackPolicy, m.controlURL, m.controlToken, c.Port, c.TLSPort)
	if err != nil {
		_ = ln.Close()
		if frameListener != nil {
			_ = frameListener.Close()
		}
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	m.control = &http.Server{Handler: http.HandlerFunc(m.controlHandler), ReadHeaderTimeout: 10 * time.Second}
	go m.control.Serve(ln)
	if frameListener != nil {
		go m.serveFramedListener(frameListener)
	}
	m.memoryRead = containerMemoryReader()
	m.pressureGate = make(chan struct{}, 1)
	m.hostMemoryReclaim = releaseHostAllocatorMemory
	m.pressureDone = make(chan struct{})
	interval := c.RateCleanupInterval
	if interval == 0 {
		interval = time.Minute
	}
	m.rateDone = m.rateLimits.sweep(m.bootCtx, interval)
	m.telemetryConfig = telemetryConfig
	m.telemetry = telemetry.New(telemetryConfig)
	go m.watchMemoryPressure()
	if inspectorListener != nil {
		m.inspector = newInspectorServer(m, inspectorListener)
	}
	constructed = true
	return m, nil
}

func (m *Manager) Start(ctx context.Context) error {
	var err error
	if m.Config.EventWorker != "" {
		m.event, err = m.startWorker(ctx, WorkerOptions{ServicePath: m.Config.EventWorker, MaybeEntrypoint: m.Config.EventEntrypoint}, "event")
		if err != nil {
			return err
		}
	}
	m.main, err = m.startWorker(ctx, WorkerOptions{ServicePath: m.Config.MainService, MaybeEntrypoint: m.Config.MainEntrypoint}, "main")
	return err
}

func (m *Manager) Create(ctx context.Context, o WorkerOptions) (*Worker, error) {
	w, _, err := m.create(ctx, o)
	return w, err
}

func (m *Manager) create(ctx context.Context, o WorkerOptions) (*Worker, bool, error) {
	o.StaticPatterns = append(append([]string(nil), o.StaticPatterns...), m.Config.GlobalStaticPatterns...)
	if o.ServicePath == "" {
		if len(o.MaybeEszip) == 0 {
			return nil, false, errors.New("service path must be defined")
		}
		o.ServicePath = filepath.Join(m.stateDir, "bundled-"+token())
	}
	service, err := filepath.Abs(o.ServicePath)
	if err != nil {
		return nil, false, err
	}
	o.ServicePath = service

	if o.OtelConfig != nil {
		copy := *o.OtelConfig
		o.OtelConfig = &copy
		if err := o.OtelConfig.Validate(); err != nil {
			return nil, false, err
		}
	}
	if value(o.MemoryLimitMb, 256) < 8 {
		return nil, false, errors.New("memoryLimitMb must be at least 8")
	}
	return m.createPooled(ctx, o)
}

func (m *Manager) startWorker(ctx context.Context, o WorkerOptions, kind string) (*Worker, error) {
	if kind == "user" {
		if w := m.takeStandby(ctx, o); w != nil {
			w, err := m.bootStandby(ctx, w)
			if err == nil {
				m.prewarm(o)
			}
			return w, err
		}
	}
	w, err := m.launchWorker(ctx, o, kind, false)
	if err == nil && w.prewarmable {
		m.prewarm(o)
	}
	return w, err
}

// launchWorker prepares and starts one engine process. A standby launch stops
// after exec: the process waits for its bootstrap input and stays unregistered
// until takeStandby hands it to a create with identical options.
func (m *Manager) launchWorker(ctx context.Context, o WorkerOptions, kind string, standby bool) (*Worker, error) {
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, errors.New("runtime is shutting down")
	}
	m.bootWG.Add(1)
	m.mu.Unlock()
	defer m.bootWG.Done()
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(m.bootCtx, cancel)
	defer stopCancel()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(m.stateDir, "worker-")
	if err != nil {
		return nil, err
	}
	failed := true
	defer func() {
		if failed {
			os.RemoveAll(dir)
		}
	}()
	root, entry, err := entrypoint(o.ServicePath, o.MaybeEntrypoint)
	var bundledAssets map[string]string
	var bundledPackages []string
	var bundleRoot string
	bundle := o.MaybeEszip
	if bundle == nil && strings.HasSuffix(o.ServicePath, ".eszip") {
		bundle, err = os.ReadFile(o.ServicePath)
	}
	if bundle != nil {
		var archive *eszip.Archive
		archive, err = eszip.Parse(bundle)
		if err == nil {
			extracted := filepath.Join(dir, "bundle")
			entry, err = archive.Extract(extracted, o.MaybeEntrypoint)
			root = extracted
			if err == nil {
				bundledPackages, err = archive.PackageDirectories(extracted)
				if err != nil {
					return nil, err
				}
				bundledAssets, err = archive.ExtractStaticAssets(filepath.Join(dir, "bundle-assets"), extracted)
				if err != nil {
					return nil, err
				}
				bundleRoot = extracted
				// An ESZIP is its module graph. Missing imports cannot fall back to
				// a registry or another worker's populated remote cache.
				remote := false
				o.AllowRemoteModules = &remote
				ctxCopy := map[string]any{}
				for k, v := range o.Context {
					ctxCopy[k] = v
				}
				ctxCopy["importMapPath"] = filepath.Join(extracted, "import-map.json")
				o.Context = ctxCopy
			}
		}
	}
	if o.MaybeModuleCode != nil {
		root, err = filepath.Abs(o.ServicePath)
		entry = filepath.Join(dir, "inline.ts")
		if err == nil {
			err = os.WriteFile(entry, []byte(*o.MaybeModuleCode), 0600)
		}
	}
	if err != nil {
		return nil, err
	}
	w := &Worker{ID: workerID(), Service: o.ServicePath, Kind: kind, Token: token(), Dir: dir, Options: o, done: make(chan struct{}), ready: make(chan error, 1), addressReady: make(chan struct{}), bootReady: make(chan struct{}), started: time.Now(), serial: make(chan struct{}, 1)}
	if o.S3FSConfig != nil {
		data, e := json.Marshal(o.S3FSConfig)
		if e != nil {
			return nil, e
		}
		var config s3fs.Config
		if e = json.Unmarshal(data, &config); e != nil {
			return nil, e
		}
		w.s3, e = s3fs.New(m.ctx, config)
		if e != nil {
			return nil, e
		}
		defer func() {
			if failed {
				w.s3.Close()
			}
		}()
	}
	w.rateRules, err = compileRules(o.TraceRateLimitOptions)
	if err != nil {
		return nil, err
	}
	w.lastUsed.Store(time.Now().UnixNano())
	tmp, err := workerTmp(dir, o.TmpFSConfig)
	if err != nil {
		return nil, err
	}
	defer func() {
		if failed {
			os.RemoveAll(tmp)
		}
	}()
	// Native configures the embedded Deno resolver with implicit CommonJS
	// detection. Add the experimental Deno switch only for a CommonJS service;
	// leaving it off for the normal ESM graph avoids changing the resolver used
	// by the runtime's own private workers.
	commonJS := commonJSService(root, entry)
	args := []string{"run", "--no-check", "--no-prompt", "--no-lock", "--unstable-sloppy-imports"}
	if commonJS {
		args = append(args, "--unstable-detect-cjs")
	}
	if m.Config.DisableModuleCache || o.NoModuleCache {
		args = append(args, "--reload")
	}
	// Native noNpm disables package.json discovery while retaining npm:
	// specifier resolution. The stock Deno --no-npm switch disables npm
	// specifiers entirely, so compileWorker applies DENO_NO_PACKAGE_JSON instead.
	if o.AllowRemoteModules != nil && !*o.AllowRemoteModules {
		args = append(args, "--no-remote")
	}
	// Config discovery is explicit because the bootstrap lives outside the service.
	configPath := ""
	for p := root; ; p = filepath.Dir(p) {
		found := false
		for _, name := range []string{"deno.json", "deno.jsonc"} {
			if _, e := os.Stat(filepath.Join(p, name)); e == nil {
				args = append(args, "--config="+filepath.Join(p, name))
				configPath = filepath.Join(p, name)
				found = true
				break
			}
		}
		if found || p == filepath.Dir(p) {
			break
		}
	}
	if !o.NoNpm && !configSetsNodeModules(configPath) && discoversPackageJSON(root) {
		// The trusted bootstrap is the compiler entrypoint, which would anchor
		// Deno's package discovery in the private state directory. Reapply the
		// user graph's discovered package.json mode explicitly.
		args = append(args, "--node-modules-dir=manual")
	}
	// A user worker normally executes a standalone binary. CommonJS graphs
	// must use Deno's loader so require() can bridge to ESM children. Copy the
	// trusted engine modules into the private worker directory before building
	// its import map; loopback workers run as UID 65532 and cannot read the
	// manager-owned 0600 files in stateDir.
	workerBootstrap, workerRuntimeEntry := m.bootstrap, m.runtimeEntry
	engineRoot := m.stateDir
	if kind == "user" && commonJS {
		if err = m.copyWorkerEngine(dir); err != nil {
			return nil, err
		}
		workerBootstrap = filepath.Join(dir, "bootstrap.js")
		workerRuntimeEntry = filepath.Join(dir, "runtime-entry.js")
		engineRoot = dir
	}
	if kind != "user" {
		args = append(args, "--allow-all")
		if v, ok := o.Context["importMapPath"].(string); ok && v != "" {
			args = append(args, "--import-map="+v)
		}
	} else {
		importMap, e := engineImportMap(root, configPath, dir, engineRoot, entry, o.Context)
		if e != nil {
			return nil, e
		}
		args = append(args, "--import-map="+importMap)
		permissions, e := permissionArgs(o, root, dir, tmp)
		if e != nil {
			return nil, e
		}
		args = append(args, permissions...)
		if !m.Config.resourceMeter {
			args = append(args, "--v8-flags=--max-old-space-size="+strconv.FormatUint(value(o.MemoryLimitMb, 256), 10))
		}
	}
	if m.inspector != nil && (kind == "user" || kind == "main" && m.Config.InspectMain) {
		w.inspector = &inspectorTarget{id: w.ID, kind: kind, mode: m.Config.InspectMode, entry: (&url.URL{Scheme: "file", Path: entry}).String(), engineFiles: m.engineFiles, registered: make(chan struct{}), controlDone: make(chan struct{})}
		if kind == "main" {
			w.inspector.bootstrapURL = (&url.URL{Scheme: "file", Path: workerBootstrap}).String()
			// Native main inspection is ordinary inspect, even when users wait
			// or break. Event workers never receive an inspector.
			w.inspector.mode = "inspect"
			args = append(args, "--inspect=127.0.0.1:0")
		} else {
			relative, _ := filepath.Rel(filepath.Dir(workerBootstrap), entry)
			w.inspector.relativeEntry = (&url.URL{Path: filepath.ToSlash(relative)}).String()
			if commonJS {
				flag, flagErr := inspectorCLIFlag(w.inspector.mode)
				if flagErr != nil {
					return nil, flagErr
				}
				args = append(args, flag)
			}
		}
	}
	args = append(args, workerBootstrap)
	conf := map[string]any{"kind": kind, "id": w.ID, "token": w.Token, "entrypoint": (&url.URL{Scheme: "file", Path: entry}).String(), "servicePath": root, "tmp": tmp, "options": o, "controlURL": m.controlURL, "frameURL": m.frameURL, "framedTransport": m.framedTransport, "resourceMeter": kind == "user" && m.Config.resourceMeter}
	if kind == "user" {
		conf["runtimeEntrypoint"] = (&url.URL{Scheme: "file", Path: workerRuntimeEntry}).String()
		// The public listener is an intentional runtime-owned loopback target:
		// native workers use it for internal main-to-user requests (including
		// outbound trace accounting). Keep that port explicit while rejecting
		// every other loopback service in the bootstrap facade.
		var loopbackPorts []int
		for _, raw := range []string{m.Config.Port, m.Config.TLSPort} {
			if port, e := strconv.Atoi(raw); e == nil && port > 0 && port <= 65535 {
				loopbackPorts = append(loopbackPorts, port)
			}
		}
		conf["loopbackPorts"] = loopbackPorts
	}
	if quota, ok := tmpUnsigned(o.TmpFSConfig["quota"]); ok {
		conf["tmpQuota"] = strconv.FormatUint(quota, 10)
	}
	opt := telemetry.WorkerConfig{Console: "Ignore"}
	if o.OtelConfig != nil {
		opt = *o.OtelConfig
	}
	if kind == "main" && m.Config.OtelMain || kind == "event" && m.Config.OtelEvent {
		opt.Tracing = true
		opt.Propagators = []string{"TraceContext", "Baggage"}
		if m.Config.OtelConsole != "" {
			opt.Console = m.Config.OtelConsole
		}
	}
	conf["telemetry"] = map[string]any{"kind": kind, "tracing_enabled": opt.Tracing, "metrics_enabled": opt.Metrics, "console": opt.Console, "propagators": opt.Propagators, "export_enabled": true, "metric_interval": m.telemetryConfig.MetricInterval().Milliseconds()}
	if bundleRoot != "" {
		conf["servicePath"] = filepath.Dir(entry)
		conf["bundleRoot"] = bundleRoot
	}
	if w.s3 != nil {
		engineOptions := o
		engineOptions.S3FSConfig = nil
		conf["options"] = engineOptions
		conf["s3"] = true
	}
	if kind == "user" {
		conf["npmRoots"] = append([]string{filepath.Join(dir, "cache", "npm"), filepath.Join(root, "node_modules")}, bundledPackages...)
		assets, e := staticAssets(o.StaticPatterns, dir)
		if e != nil {
			return nil, e
		}
		conf["staticFiles"] = assets
		for virtual, physical := range bundledAssets {
			assets[virtual] = physical
		}
	}
	if kind != "user" {
		env := make(map[string]string)
		for _, pair := range os.Environ() {
			key, val, _ := strings.Cut(pair, "=")
			env[key] = val
		}
		conf["environment"] = env
	}
	if kind == "main" {
		conf["controlToken"] = m.controlToken
		// The worker directory is private to the host's UID.
		if w.listenPath = privateSocketPath(dir, "http"); w.listenPath != "" {
			conf["listenPath"] = w.listenPath
		}
	}
	if kind == "event" {
		conf["controlToken"] = m.eventToken
	}
	executable := m.Config.Deno
	if kind == "main" && w.inspector != nil {
		executable = m.Config.inspectorDeno
	} else if kind == "main" && m.framedTransport && m.Config.resourceDeno != "" {
		// The native framed ops are part of the independently built engine. Keep
		// the stock CLI for the default path; the opt-in framed experiment uses
		// the patched CLI so bootstrap can receive the trusted native capability.
		executable = m.Config.resourceDeno
	}
	if kind == "user" {
		_, hasImportMap := o.Context["importMapPath"]
		// S3 credentials and endpoints live in the manager-owned host-side FS.
		// The child receives only the stable `s3: true` capability bit, so they
		// do not change the compiled graph and must not defeat template reuse.
		cacheable := bundleRoot == "" && o.MaybeModuleCode == nil && o.Permissions == nil && o.TmpFSConfig == nil && configPath == "" && !hasImportMap && !o.NoModuleCache && !o.NoNpm && !m.Config.DisableModuleCache
		if cacheable && !commonJS {
			args = relocatablePermissions(args, dir, tmp)
		}
		var compiled bool
		if standby {
			executable, compiled, err = m.linkStandbyExecutable(ctx, w, dir, root, workerRuntimeEntry, args, cacheable && !commonJS)
		} else {
			executable, compiled, err = m.compileWorker(ctx, dir, root, entry, workerRuntimeEntry, args, o.NoNpm, cacheable)
		}
		if err != nil {
			return nil, err
		}
		if !compiled {
			// CommonJS fallback uses the regular Deno loader with the sealed
			// import map prepared above; no standalone executable is produced.
			// Resource accounting is implemented by the patched Deno CLI bundled
			// with the image, while m.Config.Deno remains the stock graph resolver.
			executable = m.Config.Deno
			if m.Config.resourceDeno != "" {
				executable = m.Config.resourceDeno
			}
		}
		if compiled {
			base := filepath.Dir(m.bootstrap)
			relative := func(path string) string {
				rel, _ := filepath.Rel(base, path)
				return (&url.URL{Path: rel}).String()
			}
			conf["compiledPaths"] = map[string]any{"entrypoint": relative(entry), "runtimeEntrypoint": relative(workerRuntimeEntry), "servicePath": relative(conf["servicePath"].(string))}
			var npmPaths []string
			for _, path := range conf["npmRoots"].([]string) {
				npmPaths = append(npmPaths, relative(path))
			}
			conf["compiledNPM"] = npmPaths
			assetPaths := map[string]string{}
			for path, physical := range conf["staticFiles"].(map[string]string) {
				assetPaths[relative(path)] = physical
			}
			conf["compiledAssets"] = assetPaths
			args = nil
		}
		// Everything this process sees before its bootstrap input is a function
		// of the options and the cached executable. Static assets, S3 and
		// inspector state are prepared from live host state, so those workers
		// always start fresh.
		w.prewarmable = compiled && cacheable && !commonJS && w.inspector == nil && w.s3 == nil && len(conf["staticFiles"].(map[string]string)) == 0
	}
	if standby && !w.prewarmable {
		return nil, errStandbyIneligible
	}
	input, _ := json.Marshal(conf)
	input = append(input, '\n')
	cmd := exec.Command(executable, args...)
	cmd.Dir = root
	if st, e := os.Stat(root); e != nil || !st.IsDir() {
		cmd.Dir = dir
	}
	if kind == "user" {
		// Standalone executables contain a relocated virtual graph and must run
		// from their private directory. CommonJS fallback workers keep Deno's
		// normal loader rooted at the user's service path so package.json and
		// require() resolution retain native semantics.
		if args == nil {
			cmd.Dir = dir
		} else {
			cmd.Dir = root
		}
	}
	var bootstrapInput io.WriteCloser
	if kind == "user" && w.inspector != nil {
		bootstrapInput, err = cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		w.bootstrapInput = bootstrapInput
		defer func() {
			if bootstrapInput != nil {
				bootstrapInput.Close()
			}
		}()
	} else if standby {
		w.standbyInput, err = cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		w.standbyBootstrap = input
		defer func() {
			if failed {
				w.standbyInput.Close()
			}
		}()
	} else {
		cmd.Stdin = bytes.NewReader(input)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if kind == "user" {
		// Keep a non-secret PATH key in the child environment so Deno's native
		// permission check can distinguish a denied env lookup from an absent
		// key. The bootstrap facade still exposes only explicit envVars values.
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "DENO_NO_UPDATE_CHECK=1", "DENO_DIR=" + filepath.Join(dir, "cache"), "TMPDIR=" + tmp, "NO_COLOR=1"}
		if w.inspector != nil {
			cmd.Env = append(cmd.Env, "GO_EDGE_ENGINE_INSPECT_ADDR=127.0.0.1:0", "GO_EDGE_ENGINE_INSPECT_MODE="+w.inspector.mode)
			if commonJS {
				cmd.Env = append(cmd.Env, "GO_EDGE_ENGINE_INSPECT_MAIN="+(&url.URL{Scheme: "file", Path: workerBootstrap}).String())
			}
		}
		for _, p := range o.EnvVars {
			if strings.ContainsAny(p[0], "=\x00") || strings.ContainsRune(p[1], 0) {
				return nil, errors.New("invalid environment variable")
			}
			// Function variables travel over the private bootstrap input. Passing
			// them to exec would let LD_PRELOAD, TMPDIR or engine flags configure
			// the process before the worker's APIs and permissions are installed.
		}
	} else {
		cmd.Env = append(os.Environ(), "DENO_NO_UPDATE_CHECK=1", "DENO_DIR="+filepath.Join(m.stateDir, "main-cache"))
		if w.inspector != nil {
			cmd.Env = append(cmd.Env, "NO_COLOR=1")
		}
	}
	var inspectorControlRead, inspectorControlWrite *os.File
	if kind == "user" && w.inspector != nil {
		inspectorControlRead, inspectorControlWrite, err = newInspectorControlSocketpair()
		if err != nil {
			return nil, err
		}
		defer func() {
			if inspectorControlRead != nil {
				inspectorControlRead.Close()
			}
			if inspectorControlWrite != nil {
				inspectorControlWrite.Close()
			}
		}()
		cmd.ExtraFiles = append(cmd.ExtraFiles, inspectorControlWrite)
		cmd.Env = append(cmd.Env, "GO_EDGE_ENGINE_INSPECT_FD="+strconv.Itoa(2+len(cmd.ExtraFiles)))
	}
	if kind == "user" && m.Config.resourceMeter {
		var file *os.File
		w.resources, file, err = newResourceMeter(saturatedProduct(value(o.MemoryLimitMb, 256), 1024*1024), value(o.LowMemoryMultiplier, 5))
		if err != nil {
			return nil, err
		}
		defer file.Close()
		defer func() {
			if failed {
				w.resources.close()
			}
		}()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
		cmd.Env = append(cmd.Env, "GO_EDGE_ENGINE_RESOURCE_FD="+strconv.Itoa(2+len(cmd.ExtraFiles)))
	}
	inspectorEngineDropsIdentity := false
	if kind == "user" {
		if inspectorEngineDropsIdentity, err = m.loopback.prepareWorker(m.stateDir, dir, tmp, cmd, w.inspector != nil); err != nil {
			return nil, err
		}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	w.cmd = cmd
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, errors.New("runtime is shutting down")
	}
	if standby {
		w.standby = true
	} else {
		m.workers[w.ID] = w
		// Worker IDs are random UUIDs, but clear a stale tombstone defensively if a
		// caller supplies a deterministic random source in a test or embedded build.
		delete(m.earlyDropTombstones, w.ID)
	}
	m.wg.Add(1)
	if err = cmd.Start(); err != nil {
		delete(m.workers, w.ID)
		m.mu.Unlock()
		m.wg.Done()
		return nil, err
	}
	// ExtraFiles duplicates the child socket descriptor during Start. Closing
	// the parent copy is required for EOF to prove that the engine closed its
	// only copy before application code could run.
	if inspectorControlWrite != nil {
		inspectorControlWrite.Close()
		inspectorControlWrite = nil
	}
	// Publish a fully started process before Close can snapshot workers.
	m.mu.Unlock()
	failed = false
	var logs, auxiliary sync.WaitGroup
	logs.Add(2)
	go func() { defer logs.Done(); m.readOutput(w, stdout, true) }()
	go func() { defer logs.Done(); m.readOutput(w, stderr, false) }()
	if inspectorControlRead != nil {
		control := inspectorControlRead
		inspectorControlRead = nil
		w.mu.Lock()
		w.inspectorControl = control
		w.mu.Unlock()
		auxiliary.Add(1)
		go func() {
			defer auxiliary.Done()
			defer control.Close()
			defer func() {
				w.mu.Lock()
				if w.inspectorControl == control {
					w.inspectorControl = nil
				}
				w.mu.Unlock()
			}()
			if inspectorEngineDropsIdentity {
				w.inspector.readControlVerified(control, func() error {
					if cmd.Process == nil {
						return errors.New("inspector worker process is unavailable")
					}
					return verifyInspectorWorkerIdentity(cmd.Process.Pid)
				})
			} else {
				w.inspector.readControl(control)
			}
		}()
	}
	if bootstrapInput != nil {
		writer := bootstrapInput
		bootstrapInput = nil
		auxiliary.Add(1)
		go func() {
			defer auxiliary.Done()
			_ = w.inspector.writeBootstrapAfterControl(writer, input)
			w.mu.Lock()
			if w.bootstrapInput == writer {
				w.bootstrapInput = nil
			}
			w.mu.Unlock()
		}()
	}
	go func() {
		defer m.wg.Done()
		logs.Wait()
		err := cmd.Wait()
		m.mu.Lock()
		w.processExited = true
		unadopted := w.standby
		m.mu.Unlock()
		if unadopted {
			// No bootstrap input was written, so no application code ran and no
			// caller ever saw this worker: there is nothing to retire or report.
			w.standbyInput.Close()
			w.resources.close()
			close(w.done)
			os.RemoveAll(tmp)
			os.RemoveAll(dir)
			return
		}
		w.mu.Lock()
		bootstrapInput := w.bootstrapInput
		w.bootstrapInput = nil
		inspectorControl := w.inspectorControl
		w.inspectorControl = nil
		w.mu.Unlock()
		if bootstrapInput != nil {
			bootstrapInput.Close()
		}
		if inspectorControl != nil {
			inspectorControl.Close()
		}
		auxiliary.Wait()
		w.resources.close()
		w.mu.Lock()
		w.err = err
		w.mu.Unlock()
		m.retireWorker(w)
		m.inference.ReleaseOwner(w.ID)
		if w.s3 != nil {
			w.s3.Close()
		}
		if kind == "user" {
			m.retired.Add(1)
			w.mu.Lock()
			shutdownEvent := w.shutdownEvent
			if shutdownEvent != nil && w.resources != nil {
				shutdownEvent = w.shutdownUsageLocked(shutdownEvent["reason"].(string))
			}
			exception := w.uncaughtMessage
			if exception == "" && w.resources != nil {
				if sample, sampleErr := w.resources.snapshot(); sampleErr == nil {
					exception = sample.RuntimeError
					if sample.RuntimeErrorTruncated {
						exception += " [engine error truncated]"
					}
				}
			}
			w.mu.Unlock()
			if shutdownEvent != nil {
				m.emit(w, "Shutdown", shutdownEvent)
			} else if !w.stopping.Load() && (err != nil || exception != "") {
				if exception == "" {
					exception = err.Error()
				}
				cpu, _ := w.cpuAndRSS()
				m.emit(w, "UncaughtException", map[string]any{"exception": exception, "cpu_time_used": usedSince(cpu, w.baseCPU)})
			}
		}
		// Every event is queued before done, so shutdown can close the event
		// producer only after the worker group has fully reported its exit.
		// A request admitted before a normal (non-hard) exit stays retryable so
		// the caller can recreate the worker and replay a bounded request prefix.
		// This is per-worker, not an ID tombstone: native answers a fresh fetch
		// to an exited soft-limit or wall-clock early-drop worker with
		// InvalidWorkerResponse. Only idle cleanup keeps WorkerAlreadyRetired
		// admission after exit (tryDropIdle).
		w.exitedRetired.Store(!w.hardStopped.Load())
		m.mu.Lock()
		delete(m.workers, w.ID)
		m.mu.Unlock()
		if w.listenPath != "" {
			forgetUnixWorkerAddress(w.ID)
		}
		close(w.done)
		os.RemoveAll(tmp)
		os.RemoveAll(dir)
	}()
	if standby {
		return w, nil
	}
	if kind == "user" && w.inspector != nil && (w.inspector.mode == "inspect-wait" || w.inspector.mode == "inspect-brk") {
		inspectorRegistered := false
		select {
		case <-w.inspector.registered:
			inspectorRegistered = true
		case <-w.inspector.controlDone:
			select {
			case <-w.inspector.registered:
				// A valid EOF commits registration before closing controlDone.
				inspectorRegistered = true
			default:
				err = w.inspector.controlError()
				if err == nil {
					err = errors.New("inspector control handshake rejected")
				}
			}
		case <-w.done:
			err = errors.New("worker exited before becoming ready")
		case <-ctx.Done():
			err = ctx.Err()
		}
		if inspectorRegistered {
			// Native create returns a worker handle while its module is waiting
			// for the debugger. HTTP fetch waits separately for the handler.
			m.emit(w, "Boot", map[string]any{"boot_time": time.Since(w.started).Milliseconds()})
			m.bootWG.Add(1) // The original boot reference remains held until return.
			go func() {
				defer m.bootWG.Done()
				if w.resources != nil {
					select {
					case <-w.bootReady:
					case <-w.done:
					case <-m.bootCtx.Done():
					}
					return
				}
				select {
				case err := <-w.ready:
					if err != nil {
						m.stopWorker(w, "TerminationRequested")
						return
					}
					if w.resourceReady() != nil {
						m.stopWorker(w, "TerminationRequested")
						return
					}
					m.finishWorkerBoot(w, false)
				case <-w.done:
				case <-m.bootCtx.Done():
				}
			}()
			return w, nil
		}
		m.stopWorker(w, "TerminationRequested")
		return nil, err
	}
	return m.awaitWorkerBoot(ctx, w)
}

// awaitWorkerBoot waits for a started process that has its bootstrap input to
// finish booting, stopping it on failure.
func (m *Manager) awaitWorkerBoot(ctx context.Context, w *Worker) (*Worker, error) {
	var err error
	if w.resources != nil {
		select {
		case <-w.bootReady:
			return w, nil
		case err = <-w.ready:
			select {
			case <-w.bootReady:
				return w, nil
			default:
			}
			if err == nil {
				err = errors.New("engine announced HTTP readiness before its boot handshake")
			}
		case <-w.done:
			select {
			case <-w.bootReady:
				return w, nil
			default:
			}
			err = errors.New("worker exited before its boot handshake")
		case <-ctx.Done():
			err = ctx.Err()
		}
		m.stopWorker(w, "TerminationRequested")
		return nil, err
	}
	select {
	case err = <-w.ready:
	case <-w.done:
		err = errors.New("worker exited before becoming ready")
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		m.stopWorker(w, "TerminationRequested")
		return nil, err
	}
	if err = w.resourceReady(); err != nil {
		m.stopWorker(w, "TerminationRequested")
		return nil, err
	}
	m.finishWorkerBoot(w, true)
	return w, nil
}

// copyWorkerEngine gives a non-root user worker a private readable copy of the
// bootstrap graph. The manager keeps the canonical files mode 0600 because
// they are shared by the control plane; loopback workers run as UID 65532
// before application bootstrap and therefore cannot load those files. Inspector
// workers make that transition at the pinned engine's earliest entry point.
func (m *Manager) copyWorkerEngine(dir string) error {
	for _, name := range m.engineFiles {
		source := filepath.Join(m.stateDir, name)
		data, err := os.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read engine module %s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return fmt.Errorf("copy engine module %s: %w", name, err)
		}
	}
	return nil
}

func (m *Manager) finishWorkerBoot(w *Worker, reportBoot bool) {
	baseCPU, baseRSS := w.cpuAndRSS()
	w.supervisionStart = time.Now()
	w.mu.Lock()
	w.baseCPU, w.baseRSS = baseCPU, baseRSS
	w.mu.Unlock()
	w.cpuBaseline.Store(baseCPU)
	w.resetWallDeadline(w.supervisionStart)
	if w.resources == nil && w.addressReady != nil {
		w.addressOnce.Do(func() { close(w.addressReady) })
	}
	if w.Kind == "user" {
		w.mu.Lock()
		if reportBoot && !w.stopping.Load() && !w.retired.Load() {
			m.emit(w, "Boot", map[string]any{"boot_time": time.Since(w.started).Milliseconds()})
		}
		w.mu.Unlock()
		go m.supervise(w)
	}
}

func (m *Manager) readOutput(w *Worker, r io.Reader, protocol bool) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 4<<20)
	for s.Scan() {
		line := s.Text()
		if !protocol && w.inspector != nil && w.inspector.kind == "main" && w.inspector.startup(line) {
			continue
		}
		if !protocol {
			if failure := runtimeEscapeError(line); failure != "" {
				w.mu.Lock()
				if w.uncaughtMessage == "" {
					w.uncaughtMessage = failure
				}
				w.mu.Unlock()
			}
		}
		var msg struct {
			Token   string                `json:"token"`
			Type    string                `json:"type"`
			Port    int                   `json:"port"`
			Path    string                `json:"path"`
			Error   string                `json:"error"`
			Stats   map[string]any        `json:"stats"`
			Level   string                `json:"level"`
			Message string                `json:"message"`
			Data    telemetry.Observation `json:"data"`
		}
		if protocol && json.Unmarshal(s.Bytes(), &msg) == nil && msg.Token == w.Token {
			switch msg.Type {
			case "ready":
				w.readyOnce.Do(func() {
					if msg.Path != "" && msg.Path == w.listenPath {
						w.Address = unixWorkerAddress(w.ID, msg.Path)
					} else {
						w.Address = "http://127.0.0.1:" + strconv.Itoa(msg.Port)
					}
					if w.resources != nil {
						w.addressOnce.Do(func() { close(w.addressReady) })
						return
					}
					select {
					case w.ready <- nil:
					default:
					}
				})
			case "error":
				select {
				case w.ready <- errors.New(msg.Error):
				default:
				}
				w.mu.Lock()
				if w.uncaughtMessage == "" {
					w.uncaughtMessage = msg.Error
					// Once the private server has announced readiness, a later
					// top-level module failure is surfaced by native as an
					// InvalidWorkerResponse with the event-loop context. Boot
					// failures before readiness remain InvalidWorkerCreation and
					// retain the original compiler diagnostic.
					if w.runtimeBootedLocked() && !strings.HasPrefix(w.uncaughtMessage, "event loop error:") {
						w.uncaughtMessage = "event loop error: " + w.uncaughtMessage
					}
				}
				w.mu.Unlock()
			case "stats":
				w.mu.Lock()
				w.stats = msg.Stats
				w.mu.Unlock()
				heap, _ := msg.Stats["usedHeapSize"].(float64)
				external, _ := msg.Stats["externalMemory"].(float64)
				w.engineMemory.Store(&engineMemorySample{used: uint64(heap + external), valid: true, at: time.Now()})
			case "log":
				m.logConsole(w, msg.Level, msg.Message)
			case "telemetry":
				attributes, _ := w.Options.Context["otel"].(map[string]any)
				m.telemetry.Submit(msg.Data, w.ID, w.Kind, attributes)
			case "terminate":
				go m.stopWorker(w, "TerminationRequested")
			}
			continue
		}
		m.logConsole(w, "Info", line+"\n")
	}
}

func runtimeEscapeError(line string) string {
	const prefix = "runtime has escaped from the event loop unexpectedly: "
	if strings.HasPrefix(line, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(line, prefix))
	}
	return ""
}

func (m *Manager) emit(w *Worker, kind string, data any) {
	if m.Config.EventWorker == "" || w.Kind != "user" {
		return
	}
	ev := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "event_type": kind, "event": data, "metadata": map[string]any{"service_path": w.Service, "execution_id": w.ID, "otel_attributes": w.Options.Context["otel"]}}
	m.events.push(ev)
}

func (m *Manager) stopWorker(w *Worker, reason string) {
	hard := reason == "CPUTime" || reason == "WallClockTime" || reason == "Memory"
	if hard {
		// A hard limit supersedes an idle-cleanup decision. Publish that fact
		// before taking Manager.mu so tryDropIdle cannot add a tombstone after
		// this deletion, regardless of which stop request wins stopOnce.
		w.hardStopped.Store(true)
		m.mu.Lock()
		delete(m.earlyDropTombstones, w.ID)
		m.mu.Unlock()
	}
	started := false
	w.stopOnce.Do(func() {
		started = true
		w.stopping.Store(true)
		m.retireWorker(w)
		w.mu.Lock()
		bootstrapInput := w.bootstrapInput
		w.bootstrapInput = nil
		inspectorControl := w.inspectorControl
		w.inspectorControl = nil
		// Keep fallback samples now; instrumented workers refresh at process
		// exit after beforeunload and final engine polls finish.
		w.shutdownEvent = w.shutdownUsageLocked(reason)
		w.mu.Unlock()
		if bootstrapInput != nil {
			bootstrapInput.Close()
		}
		if inspectorControl != nil {
			inspectorControl.Close()
		}
		sig := syscall.SIGTERM
		wait := 500 * time.Millisecond
		if reason == "EarlyDrop" {
			sig = syscall.SIGINT
			wait = m.Config.GracefulExit
		}
		if reason == "TerminationRequested" {
			wait = m.Config.GracefulExit
		}
		if hard {
			// Native terminates V8 execution at a hard limit. A graceful signal
			// would run application handlers and extend the resource budget.
			sig = syscall.SIGKILL
			wait = 0
		}
		if w.cmd.Process != nil {
			_ = m.signalWorker(w, sig, true)
		}
		go func() {
			select {
			case <-w.done:
				return
			case <-time.After(wait):
				if w.cmd.Process != nil {
					_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
				}
			}
		}()
	})
	if hard && !started {
		// Resource monitoring continues during an early-drop callback. A
		// blocking handler must not turn a hard budget into a graceful timeout.
		w.mu.Lock()
		event := make(map[string]any, len(w.shutdownEvent))
		for key, value := range w.shutdownEvent {
			event[key] = value
		}
		event["reason"] = reason
		w.shutdownEvent = event
		w.mu.Unlock()
		if w.cmd.Process != nil {
			_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
		}
	}
}

func (m *Manager) Close(ctx context.Context) {
	m.closeOnce.Do(func() { m.close(ctx) })
}

func (m *Manager) close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, m.Config.GracefulExit)
	defer cancel()
	m.mu.Lock()
	m.closing = true
	m.mu.Unlock()
	m.dropStandbys()
	m.mu.Lock()
	list := make([]*Worker, 0, len(m.workers))
	groups := map[string][]*Worker{}
	for _, w := range m.workers {
		list = append(list, w)
		groups[w.Kind] = append(groups[w.Kind], w)
	}
	m.mu.Unlock()
	m.cancelBoot()
	force := func() {
		m.cancel() // Cancel outstanding host IO (including S3 finalizers).
		for _, w := range list {
			m.stopWorker(w, "TerminationRequested")
			if w.cmd.Process != nil {
				_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
			}
		}
	}
	wait := func(workers []*Worker) bool {
		for _, w := range workers {
			select {
			case <-w.done:
			case <-ctx.Done():
				force()
				return false
			}
		}
		return true
	}
	// Match native's termination order. Main remains available while user
	// workers finish, then the event stream reaches EOF after every producer.
	for _, kind := range []string{"user", "main"} {
		for _, w := range groups[kind] {
			m.stopWorker(w, "TerminationRequested")
		}
		if !wait(groups[kind]) {
			break
		}
	}
	// Cancelled or rejected preparations may still be unwinding filesystem
	// work; don't remove state or end events while those producers remain.
	m.bootWG.Wait()
	m.cleanupWG.Wait()
	<-m.pressureDone
	<-m.rateDone
	m.events.close()
	// Signal listeners and the stats timer are unref'ed; EventManager's EOF
	// allows normal completion of top-level loops and their awaited handlers.
	wait(groups["event"])
	m.wg.Wait()
	m.telemetry.Close(ctx)
	if m.inspector != nil {
		m.inspector.Close()
	}
	m.cancel()
	m.control.Close()
	if m.frameListener != nil {
		_ = m.frameListener.Close()
	}
	if m.loopback != nil {
		m.loopback.cleanup()
	}
	m.inference.Close()
	m.transport.CloseIdleConnections()
	m.mainTransport.CloseIdleConnections()
	os.RemoveAll(m.stateDir)
}

func (m *Manager) Done() <-chan struct{} { return m.main.done }
