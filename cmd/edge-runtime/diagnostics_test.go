package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readHostDiagnostics(t *testing.T, path string) hostDiagnostics {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var value hostDiagnostics
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestHostDiagnosticsLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.json")
	t.Setenv(diagnosticsFileEnv, path)
	t.Setenv(diagnosticsIntervalEnv, "100ms")
	ctx, cancel := context.WithCancel(context.Background())
	stop, err := startHostDiagnostics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := readHostDiagnostics(t, path)
	if first.PID != os.Getpid() || first.Goroutines < 1 || first.HeapSysBytes == 0 {
		t.Fatalf("incomplete first diagnostics snapshot: %+v", first)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("diagnostics mode=%#o want 0644", info.Mode().Perm())
	}
	deadline := time.Now().Add(2 * time.Second)
	second := first
	for second.UptimeMs <= first.UptimeMs && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		second = readHostDiagnostics(t, path)
	}
	if second.UptimeMs <= first.UptimeMs {
		t.Fatalf("diagnostics did not refresh within 2s: first=%+v second=%+v", first, second)
	}
	cancel()
	stop()
	final := readHostDiagnostics(t, path)
	if final.UptimeMs < second.UptimeMs {
		t.Fatalf("final diagnostics moved backwards: second=%+v final=%+v", second, final)
	}
}

func TestHostDiagnosticsConfiguration(t *testing.T) {
	t.Setenv(diagnosticsIntervalEnv, "99ms")
	if _, err := diagnosticsInterval(); err == nil {
		t.Fatal("sub-100ms diagnostics interval accepted")
	}
	t.Setenv(diagnosticsIntervalEnv, "not-a-duration")
	if _, err := diagnosticsInterval(); err == nil {
		t.Fatal("invalid diagnostics interval accepted")
	}
	path := filepath.Join(t.TempDir(), "missing", "host.json")
	t.Setenv(diagnosticsFileEnv, path)
	t.Setenv(diagnosticsIntervalEnv, "1s")
	if _, err := startHostDiagnostics(context.Background()); err == nil {
		t.Fatal("unwritable diagnostics path accepted")
	}
}
