package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

// The engine skips the Node globals interceptor's stack walk until an isolate
// compiles a Node-mode script. Deno code keeps Deno timers before and after
// CommonJS and node:vm code, which get Node's, as in stock Deno 2.1.4. (Native
// Supabase rejects local .cjs modules and node:vm; npm packages take the same
// create_host_defined_options path as node:vm.)
func TestNodeGlobalsFollowCallingScript(t *testing.T) {
	m, root := fixtureManager(t, `import vm from "node:vm";
const kind = () => typeof setTimeout(() => {}, 0);
const before = kind();
const cjs = (await import("./timer.cjs")).default();
const after = kind();
const script = vm.runInThisContext("typeof setTimeout(() => {}, 0)");
Deno.serve(() => Response.json({ before, cjs, after, script, later: kind() }));`, 1)
	if err := os.WriteFile(filepath.Join(root, "timer.cjs"), []byte("module.exports = () => typeof setTimeout(() => {}, 0);\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	response := pooledInvoke(t, m, w)
	const want = `{"before":"number","cjs":"object","after":"number","script":"object","later":"number"}`
	if response.Code != 200 || response.Body.String() != want {
		t.Fatalf("timer kinds = %d %s, want %s", response.Code, response.Body, want)
	}
}
