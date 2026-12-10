package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCLISignalHelper(t *testing.T) {
	if os.Getenv("GO_EDGE_SIGNAL_TEST_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg != "--" {
			continue
		}
		err := run(os.Args[i+1:])
		var signal *signalExit
		if errors.As(err, &signal) {
			os.Exit(int(signal.code))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(1)
}

func TestInterruptDuringWorkerDrainKeepsTerminationExitCode(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mainRoot, userRoot := t.TempDir(), t.TempDir()
	userSource := `addEventListener("beforeunload",()=>console.log("SIGNAL_DRAIN_STARTED"));Deno.serve(()=>{EdgeRuntime.waitUntil(new Promise(r=>setTimeout(()=>{console.log("SIGNAL_BACKGROUND_FINISHED");r()},5000)));return new Response("started")});`
	mainSource := fmt.Sprintf(`Deno.serve(async req=>{if(new URL(req.url).pathname==="/health")return new Response("ready");const worker=await EdgeRuntime.userWorkers.create({servicePath:%q,workerTimeoutMs:0,cpuTimeSoftLimitMs:0,cpuTimeHardLimitMs:0});return await worker.fetch(req)});`, userRoot)
	for path, source := range map[string]string{filepath.Join(mainRoot, "index.ts"): mainSource, filepath.Join(userRoot, "index.ts"): userSource} {
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestCLISignalHelper$", "--", "start", "--main-service", mainRoot, "--deno", deno, "--ip", "127.0.0.1", "--port", port, "--graceful-exit-timeout", "8")
	cmd.Env = append(os.Environ(), "GO_EDGE_SIGNAL_TEST_HELPER=1")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	draining, readDone := make(chan struct{}), make(chan struct{})
	var output strings.Builder
	go func() {
		defer close(readDone)
		signalled := false
		scanner := bufio.NewScanner(pipe)
		for scanner.Scan() {
			line := scanner.Text()
			output.WriteString(line + "\n")
			if !signalled && strings.Contains(line, "SIGNAL_DRAIN_STARTED") {
				signalled = true
				close(draining)
			}
		}
	}()
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		<-readDone
	}()
	client := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (string, error) {
		response, err := client.Get("http://127.0.0.1:" + port + path)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		return string(data), err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if body, err := get("/health"); err == nil && body == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CLI did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if body, err := get("/run"); err != nil || body != "started" {
		t.Fatalf("start background: %q %v", body, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-draining:
	case <-time.After(3 * time.Second):
		t.Fatal("SIGTERM did not start worker drain")
	}
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	<-readDone
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 15 {
		t.Fatalf("exit after interrupted drain: %v; %s", err, output.String())
	}
	// A race-enabled test binary has a one-second runtime exit delay.
	if time.Since(start) > 3*time.Second || strings.Contains(output.String(), "SIGNAL_BACKGROUND_FINISHED") {
		t.Fatalf("interrupt waited for background work: %s", output.String())
	}
}

func TestCLIPreservesNativeSignalExitCode(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signal.String(), func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "index.ts"), []byte(`Deno.serve(()=>new Response("ready"));`), 0600); err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
			listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestCLISignalHelper$", "--", "start", "--main-service", root, "--deno", deno, "--ip", "127.0.0.1", "--port", port, "--graceful-exit-timeout", "1")
			cmd.Env = append(os.Environ(), "GO_EDGE_SIGNAL_TEST_HELPER=1")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			client := &http.Client{Timeout: 200 * time.Millisecond}
			deadline := time.Now().Add(5 * time.Second)
			for {
				response, err := client.Get("http://127.0.0.1:" + port + "/")
				if err == nil {
					_, _ = io.Copy(io.Discard, response.Body)
					response.Body.Close()
					if response.StatusCode == 200 {
						break
					}
				}
				if time.Now().After(deadline) {
					cmd.Process.Kill()
					cmd.Wait()
					t.Fatalf("CLI was not ready: %s", output.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := cmd.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			var exit *exec.ExitError
			if signal == syscall.SIGINT {
				if err != nil {
					t.Fatalf("exit after SIGINT: %v; output: %s", err, output.String())
				}
			} else if !errors.As(err, &exit) || exit.ExitCode() != int(signal) {
				t.Fatalf("exit after %s: %v; output: %s", signal, err, output.String())
			}
		})
	}
}
