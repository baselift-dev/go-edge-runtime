package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	diagnosticsFileEnv     = "EDGE_RUNTIME_DIAGNOSTICS_FILE"
	diagnosticsIntervalEnv = "EDGE_RUNTIME_DIAGNOSTICS_INTERVAL"
)

type hostDiagnostics struct {
	Timestamp      string `json:"timestamp"`
	UptimeMs       int64  `json:"uptime_ms"`
	PID            int    `json:"pid"`
	Goroutines     int    `json:"goroutines"`
	CgoCalls       int64  `json:"cgo_calls"`
	OpenFDs        int    `json:"open_fds"`
	OSThreads      int    `json:"os_threads"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	StackInuse     uint64 `json:"stack_inuse_bytes"`
	SysBytes       uint64 `json:"sys_bytes"`
	GCCount        uint32 `json:"gc_count"`
}

func diagnosticsInterval() (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(diagnosticsIntervalEnv))
	if raw == "" {
		return 10 * time.Second, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < 100*time.Millisecond {
		return 0, fmt.Errorf("%s must be a duration of at least 100ms", diagnosticsIntervalEnv)
	}
	return value, nil
}

func countEntries(path string) int {
	entries, err := os.ReadDir(path)
	if err != nil {
		return -1
	}
	return len(entries)
}

func diagnosticsSnapshot(started time.Time) hostDiagnostics {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return hostDiagnostics{
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		UptimeMs:       time.Since(started).Milliseconds(),
		PID:            os.Getpid(),
		Goroutines:     runtime.NumGoroutine(),
		CgoCalls:       runtime.NumCgoCall(),
		OpenFDs:        countEntries("/proc/self/fd"),
		OSThreads:      countEntries("/proc/self/task"),
		HeapAllocBytes: memory.HeapAlloc,
		HeapSysBytes:   memory.HeapSys,
		StackInuse:     memory.StackInuse,
		SysBytes:       memory.Sys,
		GCCount:        memory.NumGC,
	}
}

func writeDiagnostics(path string, value hostDiagnostics) error {
	directory := filepath.Dir(path)
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(directory, ".edge-runtime-diagnostics-"+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		_ = os.Remove(temporaryPath)
	}()
	// The sampler is commonly read by an unprivileged host-side soak runner
	// through a bind mount while the runtime container itself runs as root.
	// The file contains process counters only; the containing evidence directory
	// remains the access-control boundary.
	if err = temporary.Chmod(0644); err == nil {
		_, err = temporary.Write(data)
	}
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	closed = true
	if err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

// startHostDiagnostics enables an opt-in, file-only host sampler for release
// soaks. It does not add an HTTP or JavaScript-visible API. The initial write is
// fail-closed so a configured soak cannot silently omit host evidence.
func startHostDiagnostics(ctx context.Context) (func(), error) {
	path := strings.TrimSpace(os.Getenv(diagnosticsFileEnv))
	if path == "" {
		return func() {}, nil
	}
	interval, err := diagnosticsInterval()
	if err != nil {
		return nil, err
	}
	started := time.Now()
	if err := writeDiagnostics(path, diagnosticsSnapshot(started)); err != nil {
		return nil, fmt.Errorf("initialize host diagnostics: %w", err)
	}
	stop := make(chan struct{})
	var once sync.Once
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = writeDiagnostics(path, diagnosticsSnapshot(started))
				return
			case <-stop:
				_ = writeDiagnostics(path, diagnosticsSnapshot(started))
				return
			case <-ticker.C:
				_ = writeDiagnostics(path, diagnosticsSnapshot(started))
			}
		}
	}()
	return func() {
		once.Do(func() { close(stop) })
		wait.Wait()
	}, nil
}
