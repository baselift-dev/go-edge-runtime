package runtime

import (
	"context"
	"strings"
	"testing"
)

func TestFunctionEnvironmentCannotConfigureEngineStartup(t *testing.T) {
	m, root := fixtureManager(t, `import process from "node:process";
Deno.serve(()=>Response.json({temp:Deno.env.get("TMPDIR"),nodeTemp:process.env.TMPDIR,v8:Deno.env.get("DENO_V8_FLAGS"),preload:process.env.LD_PRELOAD}));`, 2)
	m.Config.EventWorker = "capture-events"
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{
		{"TMPDIR", "/go-edge-environment-canary/nonexistent"},
		{"DENO_V8_FLAGS", "--go-edge-invalid-v8-canary"},
		{"LD_PRELOAD", "/go-edge-environment-canary/nonexistent.so"},
	}})
	want := `{"temp":"/go-edge-environment-canary/nonexistent","nodeTemp":"/go-edge-environment-canary/nonexistent","v8":"--go-edge-invalid-v8-canary","preload":"/go-edge-environment-canary/nonexistent.so"}`
	if got := invokeTest(t, m, w); got.Code != 200 || got.Body.String() != want {
		t.Fatalf("function environment: %d %s", got.Code, got.Body.String())
	}
	m.Close(context.Background())
	for {
		event, ok := m.events.pop(context.Background())
		if !ok {
			break
		}
		if event["event_type"] != "Log" {
			continue
		}
		if strings.Contains(event["event"].(map[string]any)["msg"].(string), "preloaded") {
			t.Fatal("function environment reached the ELF loader")
		}
	}
}
