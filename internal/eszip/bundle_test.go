package eszip

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBundleUsesEngineCompilerWithoutExecutingModule(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	root := t.TempDir()
	config := `{"compilerOptions":{"experimentalDecorators":true,"emitDecoratorMetadata":true,"jsx":"react","jsxFactory":"element"}}`
	if err := os.WriteFile(filepath.Join(root, "deno.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	source := `const meta=[];
Reflect.metadata=(key,value)=>(target,name)=>{meta.push([key,Array.isArray(value)?value.map(v=>v.name):value.name])};
const mark=()=>{};
class Example { @mark method(value:string):number {return value.length} }
function element(name,props,...children){return {name,children}}
const tree=<section>compiled</section>;
if(Deno.args.includes("run")) console.log(JSON.stringify({meta:meta.sort(),tree}));
else throw new Error("MODULE_MUST_NOT_EXECUTE_WHILE_BUNDLING");`
	entry := filepath.Join(root, "index.tsx")
	if err := os.WriteFile(entry, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	archive, err := Bundle(context.Background(), BundleOptions{Entrypoint: entry, Deno: deno, Checksum: "sha256"})
	if err != nil {
		t.Fatal(err)
	}
	var module Module
	for _, m := range archive.Modules {
		if strings.HasSuffix(m.Specifier, "/index.tsx") {
			module = m
		}
	}
	if !bytes.Contains(module.Source, []byte(`"design:paramtypes"`)) || bytes.Contains(module.Source, []byte("denoCacheMetadata=")) {
		t.Fatal("missing metadata or private cache trailer included")
	}
	var sm struct {
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(module.SourceMap, &sm); err != nil || len(sm.SourcesContent) != 1 || sm.SourcesContent[0] != source {
		t.Fatalf("original source map not preserved: %v", err)
	}
	// Delete the source before offline extraction/execution: metadata and JSX
	// must be in the archive, not obtained from the original files or config.
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	entry, err = archive.Extract(filepath.Join(t.TempDir(), "unpacked"), "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(deno, "run", "--no-config", "--no-remote", "--no-npm", "--no-check", entry, "run")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("execute compiled archive: %v\n%s", err, out)
	}
	want := `{"meta":[["design:paramtypes",["String"]],["design:returntype","Number"],["design:type","Function"]],"tree":{"name":"section","children":["compiled"]}}`
	if strings.TrimSpace(string(out)) != want {
		t.Fatalf("compiled semantics: %s", out)
	}
}

func TestLocalBundleAllowsCompilerWorkButNeverFetches(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	root := t.TempDir()
	entry := filepath.Join(root, "index.ts")
	if err := os.WriteFile(filepath.Join(root, "dependency.ts"), []byte(`export const value: string = "local";`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, []byte(`import {value} from "./dependency.ts"; throw new Error(value+"_MUST_NOT_RUN");`), 0600); err != nil {
		t.Fatal(err)
	}
	archive, err := Bundle(context.Background(), BundleOptions{Deno: deno, Entrypoint: entry, LocalOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, module := range archive.Modules {
		found = found || strings.HasSuffix(module.Specifier, "/dependency.ts")
	}
	if !found {
		t.Fatal("local dependency was not packaged")
	}
	var requests atomic.Int64
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write([]byte(`export const value = "remote";`))
	}))
	defer remote.Close()
	if err := os.WriteFile(entry, []byte(`import "`+remote.URL+`/module.ts";`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Bundle(context.Background(), BundleOptions{Deno: deno, Entrypoint: entry, LocalOnly: true}); err == nil {
		t.Fatal("remote graph accepted by local preparation")
	}
	if requests.Load() != 0 {
		t.Fatal("local preparation performed network IO")
	}
}
