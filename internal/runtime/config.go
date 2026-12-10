package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/telemetry"
)

type Config struct {
	IP, Port, MainService, MainEntrypoint, EventWorker, Deno, StateDir string
	Policy                                                             string
	// LoopbackPolicy enables an OS-level egress rule for the dedicated user
	// worker UID. The application-level guard remains useful for diagnostics,
	// but cannot protect against a bypass through a fresh native socket API.
	LoopbackPolicy    string
	GracefulKeepalive time.Duration
	MaxParallelism    int
	// PrewarmWorkers bounds idle user worker processes started ahead of a
	// create for recently used options (see standby.go). Zero disables it.
	PrewarmWorkers int
	// CompiledCacheMaxBytes and CompiledCacheMaxEntries bound the cache of
	// compiled user-worker executables (compiled_cache.go). Each executable
	// embeds the engine (about 137 MiB), so the byte limit decides how many
	// services keep a warm start; zero keeps the built-in defaults.
	CompiledCacheMaxBytes                                          int64
	CompiledCacheMaxEntries                                        int
	RequestBufferSize                                              uint64
	RequestWait, RequestRead, MainIdle, UserIdle, GracefulExit     time.Duration
	TLSCert, TLSKey, TLSPort                                       string
	DisableModuleCache                                             bool
	Inspect, InspectMode                                           string
	InspectMain                                                    bool
	inspectorDeno                                                  string
	resourceDeno                                                   string
	resourceMeter                                                  bool
	TCPNoDelay                                                     bool
	GlobalStaticPatterns                                           []string
	RateCleanupInterval                                            time.Duration
	EventWorkerExitTimeoutSeconds                                  uint64
	EventEntrypoint                                                string
	OtelMain, OtelEvent                                            bool
	OtelConsole                                                    string
	BeforeUnloadWallPct, BeforeUnloadCPUPct, BeforeUnloadMemoryPct *uint64
}

func (c *Config) Validate() error {
	if c.Policy != "per_worker" && c.Policy != "per_request" && c.Policy != "oneshot" {
		return errors.New("policy must be per_worker, per_request or oneshot")
	}
	if c.MaxParallelism < 1 || c.MaxParallelism > 9998 {
		return errors.New("max-parallelism must be between 1 and 9998")
	}
	if err := validateLoopbackPolicy(c.LoopbackPolicy); err != nil {
		return err
	}
	if c.RequestBufferSize > uint64(^uint(0)>>1) {
		return errors.New("request-buffer-size exceeds supported range")
	}
	if c.RequestWait < 0 || c.RequestRead < 0 || c.MainIdle < 0 || c.UserIdle < 0 || c.GracefulExit < 0 || c.RateCleanupInterval < 0 || c.GracefulKeepalive < 0 {
		return errors.New("timeouts cannot be negative")
	}
	if c.TLSPort != "" && (c.TLSCert == "" || c.TLSKey == "") {
		return errors.New("TLS requires --cert and --key")
	}
	for _, pct := range []*uint64{c.BeforeUnloadWallPct, c.BeforeUnloadCPUPct, c.BeforeUnloadMemoryPct} {
		if pct != nil && *pct > 99 {
			return errors.New("beforeunload ratios must be between 0 and 99")
		}
	}
	if err := verifyRuntimeInitEngine(); err != nil {
		return err
	}
	var resourceErr error
	c.resourceMeter, resourceErr = hasResourceEngine()
	if resourceErr != nil {
		return resourceErr
	}
	if c.resourceMeter {
		c.resourceDeno, resourceErr = verifiedEngineCLI()
		if resourceErr != nil {
			return resourceErr
		}
	}
	if c.Inspect != "" {
		if err := verifyInspectorEngine(); err != nil {
			return err
		}
		// CommonJS user graphs execute through the patched Deno CLI rather than
		// a standalone archive. Pin and select that exact CLI whenever user
		// inspection is enabled, even if resource metering is disabled.
		if c.resourceDeno == "" {
			var err error
			c.resourceDeno, err = verifiedEngineCLI()
			if err != nil {
				return err
			}
		}
		if c.InspectMain {
			c.inspectorDeno = c.resourceDeno
		}
	}
	return nil
}

type WorkerOptions struct {
	ServicePath           string                  `json:"servicePath"`
	EnvVars               [][2]string             `json:"envVars"`
	NoModuleCache         bool                    `json:"noModuleCache"`
	NoNpm                 bool                    `json:"noNpm"`
	ForceCreate           bool                    `json:"forceCreate"`
	AllowRemoteModules    *bool                   `json:"allowRemoteModules"`
	CustomModuleRoot      string                  `json:"customModuleRoot"`
	Permissions           map[string]any          `json:"permissions"`
	MaybeEszip            []byte                  `json:"maybeEszip"`
	MaybeEntrypoint       string                  `json:"maybeEntrypoint"`
	MaybeModuleCode       *string                 `json:"maybeModuleCode"`
	MemoryLimitMb         *uint64                 `json:"memoryLimitMb"`
	LowMemoryMultiplier   *uint64                 `json:"lowMemoryMultiplier"`
	WorkerTimeoutMs       *uint64                 `json:"workerTimeoutMs"`
	CPUTimeSoftLimitMs    *uint64                 `json:"cpuTimeSoftLimitMs"`
	CPUTimeHardLimitMs    *uint64                 `json:"cpuTimeHardLimitMs"`
	StaticPatterns        []string                `json:"staticPatterns"`
	S3FSConfig            S3FSConfig              `json:"s3FsConfig"`
	TmpFSConfig           TmpFSConfig             `json:"tmpFsConfig"`
	OtelConfig            *telemetry.WorkerConfig `json:"otelConfig"`
	Context               map[string]any          `json:"context"`
	TraceRateLimitOptions *RateLimitOptions       `json:"traceRateLimitOptions"`
}

func value(p *uint64, fallback uint64) uint64 {
	if p != nil {
		return *p
	}
	return fallback
}

func entrypoint(service, entry string) (string, string, error) {
	root, err := filepath.Abs(service)
	if err != nil {
		return "", "", err
	}
	if entry != "" {
		if len(entry) > 7 && entry[:7] == "file://" {
			entry = entry[7:]
		}
		if !filepath.IsAbs(entry) {
			entry = filepath.Join(root, entry)
		}
		if _, err := os.Stat(entry); err != nil {
			return "", "", err
		}
		return root, entry, nil
	}
	st, err := os.Stat(root)
	if err != nil {
		return "", "", err
	}
	if !st.IsDir() {
		return filepath.Dir(root), root, nil
	}
	for _, name := range []string{"index.ts", "index.tsx", "index.js", "index.mjs", "index.jsx"} {
		p := filepath.Join(root, name)
		if _, err := os.Stat(p); err == nil {
			return root, p, nil
		}
	}
	// Native Deno resolves a directory service through package.json when its
	// `main` field names the application entrypoint. This is required by
	// CommonJS services that intentionally do not have an index.* file.
	packagePath := filepath.Join(root, "package.json")
	if data, readErr := os.ReadFile(packagePath); readErr == nil {
		var packageMeta struct {
			Main string `json:"main"`
		}
		if json.Unmarshal(data, &packageMeta) == nil && strings.TrimSpace(packageMeta.Main) != "" {
			candidate := filepath.Join(root, filepath.FromSlash(packageMeta.Main))
			if resolved, ok := resolveEntrypointCandidate(candidate); ok {
				return root, resolved, nil
			}
		}
	}
	return "", "", fmt.Errorf("could not find an entrypoint in %s", root)
}

func resolveEntrypointCandidate(candidate string) (string, bool) {
	if info, err := os.Stat(candidate); err == nil {
		if !info.IsDir() {
			return candidate, true
		}
		for _, name := range []string{"index.ts", "index.tsx", "index.js", "index.mjs", "index.jsx", "index.cjs"} {
			if resolved, ok := resolveEntrypointCandidate(filepath.Join(candidate, name)); ok {
				return resolved, true
			}
		}
		return "", false
	}
	for _, ext := range []string{".ts", ".tsx", ".js", ".mjs", ".jsx", ".cjs"} {
		if resolved, err := filepath.Abs(candidate + ext); err == nil {
			if info, statErr := os.Stat(resolved); statErr == nil && !info.IsDir() {
				return resolved, true
			}
		}
	}
	return "", false
}
