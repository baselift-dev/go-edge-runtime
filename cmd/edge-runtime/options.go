package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	edge "github.com/zhangjunzhao/go-edge-runtime/internal/runtime"
)

func parseStart(args []string) (edge.Config, error) {
	if err := rejectSwitchValues(args); err != nil {
		return edge.Config{}, err
	}
	f := flag.NewFlagSet("start", flag.ContinueOnError)
	c := edge.Config{}
	f.StringVar(&c.MainService, "main-service", "examples/main", "Main service directory or module")
	f.StringVar(&c.MainEntrypoint, "main-entrypoint", "", "Main module entrypoint")
	f.StringVar(&c.EventWorker, "event-worker", "", "Event worker directory")
	f.StringVar(&c.EventEntrypoint, "events-entrypoint", "", "Event worker module entrypoint")
	f.StringVar(&c.IP, "ip", "0.0.0.0", "Listen IP")
	f.StringVar(&c.IP, "i", "0.0.0.0", "Listen IP")
	f.StringVar(&c.Port, "port", env("EDGE_RUNTIME_PORT", "9000"), "HTTP port")
	f.StringVar(&c.Port, "p", env("EDGE_RUNTIME_PORT", "9000"), "HTTP port")
	f.StringVar(&c.Deno, "deno", env("DENO_BIN", "deno"), "Deno engine executable")
	f.StringVar(&c.StateDir, "state-dir", env("GO_EDGE_STATE_DIR", ""), "Private temporary state parent directory")
	f.StringVar(&c.Policy, "policy", "per_worker", "Pool policy: per_worker, per_request, oneshot")
	f.StringVar(&c.LoopbackPolicy, "loopback-policy", env("EDGE_RUNTIME_LOOPBACK_POLICY", "disabled"), "Worker loopback egress policy: disabled, best-effort or required")
	f.IntVar(&c.MaxParallelism, "max-parallelism", edge.AvailableParallelism(), "Maximum workers per service (forceCreate may overflow; oneshot uses 1)")
	wait := f.Uint64("request-wait-timeout", 10000, "Worker boot/acquisition timeout in milliseconds")
	read := f.Uint64("request-read-timeout", 0, "Request read timeout in milliseconds")
	requestBuffer := f.Uint64("request-buffer-size", 16384, "Buffer size of the HTTP transport used to forward a request to a worker")
	mainIdle := f.Uint64("main-worker-request-idle-timeout", 0, "Main response timeout in milliseconds")
	userIdle := f.Uint64("user-worker-request-idle-timeout", 0, "User response header timeout in milliseconds")
	keepaliveRatio := f.Uint64("experimental-graceful-exit-keepalive-deadline-ratio", 0, "Accept requests on existing connections during this percentage of graceful exit (0..95)")
	grace := f.Uint64("graceful-exit-timeout", 15, "Graceful shutdown timeout in seconds")
	f.Uint64Var(&c.EventWorkerExitTimeoutSeconds, "event-worker-exit-timeout", 10, "Native event-worker exit setting (currently unused by native drain)")
	cleanup := f.Uint64("rate-limit-table-cleanup-interval", 60, "Expired outbound rate-limit sweep interval in seconds")
	f.Var((*repeatedStrings)(&c.GlobalStaticPatterns), "static", "Glob pattern added to every user worker's static resources; repeatable")
	c.TCPNoDelay = true
	f.Func("tcp-nodelay", "Disable Nagle on public accepted sockets (optional Boolish value)", func(raw string) error {
		switch strings.ToLower(raw) {
		case "true", "t", "1", "yes", "y", "on":
			c.TCPNoDelay = true
		case "false", "f", "0", "no", "n", "off":
			c.TCPNoDelay = false
		default:
			return fmt.Errorf("invalid boolean %q", raw)
		}
		return nil
	})
	c.BeforeUnloadWallPct = f.Uint64("dispatch-beforeunload-wall-clock-ratio", 90, "Wall-clock beforeunload percentage (0 disables, maximum 99)")
	c.BeforeUnloadCPUPct = f.Uint64("dispatch-beforeunload-cpu-ratio", 90, "CPU beforeunload percentage (0 disables, maximum 99)")
	c.BeforeUnloadMemoryPct = f.Uint64("dispatch-beforeunload-memory-ratio", 90, "Memory beforeunload percentage (0 disables, maximum 99)")
	f.StringVar(&c.TLSPort, "tls", env("EDGE_RUNTIME_TLS", ""), "Additional TLS port")
	f.StringVar(&c.TLSKey, "key", env("EDGE_RUNTIME_TLS_KEY_PATH", ""), "PEM private key")
	f.StringVar(&c.TLSCert, "cert", env("EDGE_RUNTIME_TLS_CERT_PATH", ""), "PEM certificate")
	f.BoolVar(&c.DisableModuleCache, "disable-module-cache", false, "Reload modules")
	f.StringVar(&c.Inspect, "inspect", "", "Deno inspector address")
	inspectBreak := f.String("inspect-brk", "", "Inspector address; break before the first user module executes")
	inspectWait := f.String("inspect-wait", "", "Inspector address; wait for a debugger before running user modules")
	f.BoolVar(&c.InspectMain, "inspect-main", false, "Enable inspector for the main worker")
	f.Func("enable-otel", "Enable tracing in main,event (repeatable, optional comma-separated value)", func(raw string) error {
		for _, kind := range strings.Split(raw, ",") {
			switch kind {
			case "main":
				c.OtelMain = true
			case "event":
				c.OtelEvent = true
			default:
				return fmt.Errorf("invalid OpenTelemetry worker kind %q", kind)
			}
		}
		return nil
	})
	f.Func("otel-console", "OpenTelemetry console mode: ignore, capture, replace", func(raw string) error {
		switch raw {
		case "ignore":
			c.OtelConsole = "Ignore"
		case "capture":
			c.OtelConsole = "Capture"
		case "replace":
			c.OtelConsole = "Replace"
		default:
			return fmt.Errorf("invalid OpenTelemetry console mode %q", raw)
		}
		return nil
	})
	if err := f.Parse(normalizeStartArgs(args)); err != nil {
		return c, err
	}
	if f.NArg() > 0 {
		return c, fmt.Errorf("unexpected arguments: %s", strings.Join(f.Args(), " "))
	}
	for _, p := range []string{c.Port, c.TLSPort} {
		if p != "" {
			n, e := strconv.Atoi(p)
			if e != nil || n < 0 || n > 65535 {
				return c, fmt.Errorf("invalid port %q", p)
			}
		}
	}
	inspectorCount := 0
	for mode, address := range map[string]string{"inspect": c.Inspect, "inspect-brk": *inspectBreak, "inspect-wait": *inspectWait} {
		if address == "" {
			continue
		}
		inspectorCount++
		if _, err := netip.ParseAddrPort(address); err != nil {
			return c, fmt.Errorf("invalid inspector address %q", address)
		}
		c.Inspect, c.InspectMode = address, mode
	}
	if inspectorCount > 1 {
		return c, fmt.Errorf("inspector modes are mutually exclusive")
	}
	if c.InspectMain && inspectorCount == 0 {
		return c, fmt.Errorf("--inspect-main requires an inspector mode")
	}
	for _, pct := range []*uint64{c.BeforeUnloadWallPct, c.BeforeUnloadCPUPct, c.BeforeUnloadMemoryPct} {
		if *pct > 99 {
			return c, fmt.Errorf("beforeunload ratios must be between 0 and 99")
		}
	}
	// Go-only: native creates isolates in-process and has no equivalent flag.
	// Empty means unset, as compose interpolation commonly passes it.
	rawPrewarm := strings.TrimSpace(os.Getenv("GO_EDGE_PREWARM_WORKERS"))
	if rawPrewarm == "" {
		rawPrewarm = "2"
	}
	prewarm, err := strconv.Atoi(rawPrewarm)
	if err != nil || prewarm < 0 || prewarm > 64 {
		return c, fmt.Errorf("GO_EDGE_PREWARM_WORKERS must be between 0 and 64")
	}
	c.PrewarmWorkers = prewarm
	// Go-only: the cache of compiled user-worker executables. Each entry embeds
	// the engine (about 137 MiB), and a service whose executable was evicted
	// recompiles on its next cold start (about one second). Size the cache for
	// the number of distinct functions a container serves.
	if raw := strings.TrimSpace(os.Getenv("GO_EDGE_COMPILED_CACHE_MAX_MIB")); raw != "" {
		mib, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || mib < 256 || mib > 1<<20 {
			return c, fmt.Errorf("GO_EDGE_COMPILED_CACHE_MAX_MIB must be between 256 and 1048576")
		}
		c.CompiledCacheMaxBytes = mib << 20
	}
	if raw := strings.TrimSpace(os.Getenv("GO_EDGE_COMPILED_CACHE_MAX_ENTRIES")); raw != "" {
		entries, err := strconv.Atoi(raw)
		if err != nil || entries < 1 || entries > 1024 {
			return c, fmt.Errorf("GO_EDGE_COMPILED_CACHE_MAX_ENTRIES must be between 1 and 1024")
		}
		c.CompiledCacheMaxEntries = entries
	}
	const maxDuration = uint64(1<<63 - 1)
	if *cleanup == 0 {
		return c, fmt.Errorf("--rate-limit-table-cleanup-interval must be >= 1 second")
	}
	if *cleanup > maxDuration/uint64(time.Second) || c.EventWorkerExitTimeoutSeconds == ^uint64(0) {
		return c, fmt.Errorf("exit or cleanup interval exceeds supported range")
	}
	c.RateCleanupInterval = time.Duration(*cleanup) * time.Second
	for _, duration := range []uint64{*wait, *read, *mainIdle, *userIdle} {
		if duration > maxDuration/uint64(time.Millisecond) {
			return c, fmt.Errorf("millisecond timeout exceeds supported duration")
		}
	}
	if *requestBuffer > uint64(^uint(0)>>1) {
		return c, fmt.Errorf("request-buffer-size exceeds supported range")
	}
	c.RequestBufferSize = *requestBuffer
	if *grace > maxDuration/uint64(time.Second) {
		return c, fmt.Errorf("graceful exit timeout exceeds supported duration")
	}
	c.RequestWait = time.Duration(*wait) * time.Millisecond
	c.RequestRead = time.Duration(*read) * time.Millisecond
	c.MainIdle = time.Duration(*mainIdle) * time.Millisecond
	c.UserIdle = time.Duration(*userIdle) * time.Millisecond
	c.GracefulExit = time.Duration(*grace) * time.Second
	if *keepaliveRatio > 95 {
		return c, fmt.Errorf("keepalive deadline ratio must be between 0 and 95")
	}
	// Divide before multiplying to avoid duration overflow; native rounds to ms.
	graceMS := *grace * 1000
	c.GracefulKeepalive = time.Duration((graceMS/100)**keepaliveRatio+(graceMS%100)**keepaliveRatio/100) * time.Millisecond
	return c, nil
}

// Match native optional-value syntax: TLS also accepts a separate port, while
// inspector values require '='.
func normalizeStartArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for i, arg := range args {
		switch arg {
		case "--tls":
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				arg += "=443"
			}
		case "--inspect", "--inspect-brk", "--inspect-wait":
			arg += "=127.0.0.1:9229"
		case "--tcp-nodelay":
			arg += "=true"
		case "--enable-otel":
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				arg += "=main,event"
			}
		case "--event-worker-exit-timeout", "--graceful-exit-timeout":
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				arg += "=0"
			}
		}
		result = append(result, arg)
	}
	return result
}

// Native cache switches take no value, even though their internal value parser
// has a boolean representation.
func rejectSwitchValues(args []string) error {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--disable-module-cache=") {
			return fmt.Errorf("--disable-module-cache does not accept a value")
		}
	}
	return nil
}
