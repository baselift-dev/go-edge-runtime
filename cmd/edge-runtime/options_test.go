package main

import (
	"testing"
	"time"
)

func TestStartOptionalTLSAndEventsEntrypoint(t *testing.T) {
	for _, args := range [][]string{{"--tls"}, {"--tls=443"}, {"--tls", "443"}} {
		args = append(args, "--key", "test.key", "--cert", "test.crt", "--events-entrypoint", "file:///alternate.ts")
		c, err := parseStart(args)
		if err != nil {
			t.Fatal(err)
		}
		if c.TLSPort != "443" || c.EventEntrypoint != "file:///alternate.ts" {
			t.Fatalf("optional arguments: %+v", c)
		}
		if c.TLSKey != "test.key" || c.TLSCert != "test.crt" {
			t.Fatalf("TLS options: %+v", c)
		}
	}
}

func TestStartInspectorSyntaxAndUnavailableEngine(t *testing.T) {
	t.Setenv("DENO_COMPILE_CACHE", t.TempDir())
	for _, mode := range []string{"inspect", "inspect-brk", "inspect-wait"} {
		c, err := parseStart([]string{"--" + mode, "--inspect-main"})
		if err != nil {
			t.Fatal(err)
		}
		if c.Inspect != "127.0.0.1:9229" || c.InspectMode != mode || !c.InspectMain {
			t.Fatalf("inspector syntax: %+v", c)
		}
		// Parsing native syntax must not imply that this independent engine
		// can provide a debugger. Reject it before starting any worker.
		if err := c.Validate(); err == nil {
			t.Fatal("standalone inspector silently accepted")
		}
	}
	for _, args := range [][]string{{"--inspect-main"}, {"--inspect", "127.0.0.1:9229"}, {"--inspect", "--inspect-brk"}, {"--inspect=hostname:9229"}} {
		if _, err := parseStart(args); err == nil {
			t.Fatalf("invalid inspector arguments accepted: %v", args)
		}
	}
}

func TestStartRatioAndDurationBounds(t *testing.T) {
	c, err := parseStart([]string{"--dispatch-beforeunload-wall-clock-ratio", "0", "--dispatch-beforeunload-cpu-ratio", "37", "--dispatch-beforeunload-memory-ratio", "99", "--graceful-exit-timeout", "2"})
	if err != nil {
		t.Fatal(err)
	}
	if *c.BeforeUnloadWallPct != 0 || *c.BeforeUnloadCPUPct != 37 || *c.BeforeUnloadMemoryPct != 99 || c.GracefulExit != 2*time.Second {
		t.Fatalf("ratios: %+v", c)
	}
	for _, args := range [][]string{{"--dispatch-beforeunload-cpu-ratio", "100"}, {"--dispatch-beforeunload-memory-ratio", "-1"}, {"--request-wait-timeout", "18446744073709551615"}, {"--graceful-exit-timeout", "18446744073709551615"}} {
		if _, err := parseStart(args); err == nil {
			t.Fatalf("invalid bound accepted: %v", args)
		}
	}
}

func TestStartTransportStaticAndCleanupOptions(t *testing.T) {
	for _, raw := range []string{"true", "TRUE", "1", "y", "yes", "on", "false", "FALSE", "0", "n", "no", "off"} {
		c, err := parseStart([]string{"--tcp-nodelay=" + raw, "--request-buffer-size", "8192", "--static", "global/*.txt", "--static", "other/*.bin", "--rate-limit-table-cleanup-interval", "3", "--event-worker-exit-timeout"})
		if err != nil {
			t.Fatal(raw, err)
		}
		if c.RequestBufferSize != 8192 || c.RateCleanupInterval != 3*time.Second || len(c.GlobalStaticPatterns) != 2 || c.EventWorkerExitTimeoutSeconds != 0 {
			t.Fatalf("%s: %+v", raw, c)
		}
	}
	for _, args := range [][]string{{"--tcp-nodelay", "false"}, {"--tcp-nodelay=wrong"}, {"--rate-limit-table-cleanup-interval", "0"}, {"--request-buffer-size", "18446744073709551615"}} {
		if _, err := parseStart(args); err == nil {
			t.Fatalf("invalid arguments accepted: %v", args)
		}
	}
}

func TestKeepaliveRatioBoundsAndDuration(t *testing.T) {
	for _, item := range []struct {
		seconds, ratio string
		want           time.Duration
	}{
		{"4", "0", 0}, {"4", "50", 2 * time.Second}, {"3", "95", 2850 * time.Millisecond},
		{"9223372036", "95", 8762203434200 * time.Millisecond},
	} {
		c, err := parseStart([]string{"--graceful-exit-timeout", item.seconds, "--experimental-graceful-exit-keepalive-deadline-ratio", item.ratio})
		if err != nil || c.GracefulKeepalive != item.want {
			t.Fatalf("%+v: got %s error %v", item, c.GracefulKeepalive, err)
		}
	}
	for _, ratio := range []string{"96", "-1", "18446744073709551615"} {
		if _, err := parseStart([]string{"--experimental-graceful-exit-keepalive-deadline-ratio", ratio}); err == nil {
			t.Fatalf("accepted ratio %s", ratio)
		}
	}
}

func TestStartPrewarmWorkersEnvironment(t *testing.T) {
	for raw, want := range map[string]int{"": 2, "0": 0, "5": 5, "64": 64} {
		t.Setenv("GO_EDGE_PREWARM_WORKERS", raw)
		c, err := parseStart(nil)
		if err != nil || c.PrewarmWorkers != want {
			t.Fatalf("%q: %d %v", raw, c.PrewarmWorkers, err)
		}
	}
	for _, raw := range []string{"-1", "65", "two"} {
		t.Setenv("GO_EDGE_PREWARM_WORKERS", raw)
		if _, err := parseStart(nil); err == nil {
			t.Fatalf("invalid GO_EDGE_PREWARM_WORKERS accepted: %q", raw)
		}
	}
}
