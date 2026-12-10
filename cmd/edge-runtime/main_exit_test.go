package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestMainWorkerLossExitsWithFailure(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, action := range map[string]string{
		"exception":   `throw new Error("MAIN_EXIT_PROBE")`,
		"termination": `EdgeRuntime.scheduleTermination()`,
		"exit-api":    `Deno.exit(0)`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			source := `Deno.serve(()=>new Response("ready"));console.log("MAIN_STARTED");setTimeout(()=>{` + action + `},100);`
			if err := os.WriteFile(filepath.Join(root, "index.ts"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestCLISignalHelper$", "--", "start", "--main-service", root, "--deno", deno, "--ip", "127.0.0.1", "--port", "0", "--graceful-exit-timeout", "1")
			cmd.Env = append(os.Environ(), "GO_EDGE_SIGNAL_TEST_HELPER=1")
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil || !bytes.Contains(output, []byte("MAIN_STARTED")) || !bytes.Contains(output, []byte("main worker has been destroyed")) {
				t.Fatalf("main worker loss: %v; output: %s", err, output)
			}
			if name == "exit-api" && !bytes.Contains(output, []byte("Deno.exit is not a function")) {
				t.Fatalf("main Deno.exit remained exposed: %s", output)
			}
		})
	}
}
