package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSealCompiledImportsUsesValidDenyPrefix(t *testing.T) {
	const wantDenyPrefix = "go-edge-denied:///"
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN is required for the Deno import-map regression test")
	}
	var err error
	deno, err = exec.LookPath(deno)
	if err != nil {
		t.Fatal(err)
	}
	deno, err = filepath.Abs(deno)
	if err != nil {
		t.Fatal(err)
	}

	base := t.TempDir()
	root := filepath.Join(base, "app")
	dir := filepath.Join(base, "worker")
	state := filepath.Join(base, "state")
	engine := filepath.Join(base, "engine")
	for _, path := range []string{root, dir, state, engine} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	entry := filepath.Join(root, "index.ts")
	dependency := filepath.Join(root, "dependency.ts")
	secret := filepath.Join(base, "readable-but-undeclared.ts")
	bootstrap := filepath.Join(engine, "bootstrap.js")
	s3Worker := filepath.Join(state, "s3-worker.js")
	for path, source := range map[string]string{
		dependency: `export default "known";`,
		secret:     `export default "must-not-load";`,
		bootstrap:  `export {};`,
		s3Worker:   `export {};`,
	} {
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	secretURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(secret)}).String()
	entrySource := `import value from "fixture";
const target = ["` + secretURL[:len(secretURL)-1] + `", "` + secretURL[len(secretURL)-1:] + `"].join("");
let resolved = "";
let denied = false;
try {
  resolved = import.meta.resolve(target);
  await import(target);
} catch (error) {
  denied = error instanceof TypeError;
}
console.log(JSON.stringify({ value, resolved, denied }));
`
	if err := os.WriteFile(entry, []byte(entrySource), 0600); err != nil {
		t.Fatal(err)
	}

	mapPath := filepath.Join(dir, "engine-import-map.json")
	initial := map[string]any{
		"imports": map[string]any{},
		"scopes": map[string]map[string]any{
			(&url.URL{Scheme: "file", Path: filepath.ToSlash(root) + "/"}).String(): {
				"fixture": (&url.URL{Scheme: "file", Path: filepath.ToSlash(dependency)}).String(),
			},
		},
	}
	data, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	manager := &Manager{Config: Config{Deno: deno}, stateDir: state, bootstrap: bootstrap}
	environment := []string{
		"DENO_DIR=" + filepath.Join(base, "deno-cache"),
		"DENO_NO_UPDATE_CHECK=1",
		"NO_COLOR=1",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dependencies, err := manager.sealCompiledImports(
		ctx,
		root,
		dir,
		entry,
		[]string{"run", "--no-lock", "--import-map=" + mapPath, "runtime-entry.js"},
		environment,
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range dependencies {
		if path == secret {
			t.Fatal("undeclared readable file was captured in the compiled graph")
		}
	}

	data, err = os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("null")) {
		t.Fatalf("sealed import map contains an invalid null address: %s", data)
	}
	var sealed struct {
		Imports map[string]any            `json:"imports"`
		Scopes  map[string]map[string]any `json:"scopes"`
	}
	if err := json.Unmarshal(data, &sealed); err != nil {
		t.Fatal(err)
	}
	if got := sealed.Imports["file:///"]; got != wantDenyPrefix {
		t.Fatalf("global file deny prefix = %#v, want %q", got, wantDenyPrefix)
	}
	if len(sealed.Scopes) != 1 {
		t.Fatalf("sealed scopes = %#v", sealed.Scopes)
	}
	for scope, imports := range sealed.Scopes {
		if got := imports["file:///"]; got != wantDenyPrefix {
			t.Fatalf("scope %q file deny prefix = %#v, want %q", scope, got, wantDenyPrefix)
		}
	}

	cmd := exec.CommandContext(ctx, deno, "run", "--quiet", "--no-lock", "--import-map="+mapPath, entry)
	cmd.Dir = root
	cmd.Env = environment
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Deno rejected or failed to execute the sealed import map: %v: %s", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "Import map diagnostics") {
		t.Fatalf("Deno reported import-map diagnostics: %s", stderr.String())
	}
	var result struct {
		Value    string `json:"value"`
		Resolved string `json:"resolved"`
		Denied   bool   `json:"denied"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("decode Deno result %q: %v", stdout.String(), err)
	}
	wantResolved := wantDenyPrefix + strings.TrimPrefix(secretURL, "file:///")
	if result.Value != "known" || !result.Denied || result.Resolved != wantResolved {
		t.Fatalf("sealed import-map behavior = %#v, want known dependency and denied %q", result, wantResolved)
	}
}
