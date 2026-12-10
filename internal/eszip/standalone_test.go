package eszip

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBYONMCompilerConversionOffline(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	sentinel := filepath.Join(root, "executed")
	files := map[string]string{
		"deno.json":                           `{"nodeModulesDir":"manual","imports":{"mapped":"./dep.ts"}}`,
		"package.json":                        `{"type":"module","dependencies":{"local-pkg":"1.0.0"}}`,
		"node_modules/local-pkg/package.json": `{"name":"local-pkg","version":"1.0.0","type":"module","main":"index.js"}`,
		"node_modules/local-pkg/index.js":     `export default 42;`,
		"dep.ts":                              `export const label: string = "mapped";`,
		"index.ts":                            `import value from "local-pkg";import {label} from "mapped";Deno.writeTextFileSync(` + strconv.Quote(sentinel) + `,"executed");console.log(value,label);`,
	}
	for name, data := range files {
		p := filepath.Join(source, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := Bundle(ctx, BundleOptions{Entrypoint: filepath.Join(source, "index.ts"), Deno: deno, Checksum: "sha256"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("bundling executed application: %v", err)
	}
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a, err = Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "output")
	entry, err := a.Extract(output, "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(output, "deno.json"), "--import-map", filepath.Join(output, "import-map.json"), "--allow-write="+sentinel, entry)
	cmd.Env = bundleEnvironment(t.TempDir())
	result, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(result)) != "42 mapped" {
		t.Fatalf("offline conversion: %v %s", err, result)
	}
}

func TestStandaloneSectionsRejectTruncationAndLengths(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("d3n0l4nd")
	for _, part := range [][]byte{[]byte(`{}`), nil, make([]byte, 8), []byte(`{}`), nil} {
		binary.Write(&b, binary.LittleEndian, uint64(len(part)))
		b.Write(part)
	}
	b.WriteString("d3n0l4nd")
	data := b.Bytes()
	if _, err := standaloneSections(data); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(data); i++ {
		if _, err := standaloneSections(data[:i]); err == nil {
			t.Fatalf("truncated prefix %d accepted", i)
		}
	}
	corrupt := bytes.Clone(data)
	binary.LittleEndian.PutUint64(corrupt[8:], ^uint64(0))
	if _, err := standaloneSections(corrupt); err == nil {
		t.Fatal("overflowing size accepted")
	}
	if _, err := standaloneSections(append(bytes.Clone(data), 0)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestBYONMRemoteModulesSurviveOfflineExtraction(t *testing.T) {
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/remote.ts", http.StatusFound)
		case "/remote.ts":
			w.Header().Set("Content-Type", "application/typescript")
			io.WriteString(w, `import data from "./data.json" with {type:"json"};export const number: number = data.number;`)
		case "/data.json":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"number":21}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.MkdirAll(filepath.Join(source, "node_modules/local-pkg"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"deno.json": `{"nodeModulesDir":"manual"}`, "package.json": `{"type":"module","dependencies":{"local-pkg":"1.0.0"}}`, "node_modules/local-pkg/package.json": `{"name":"local-pkg","version":"1.0.0","type":"module","main":"index.js"}`, "node_modules/local-pkg/index.js": `export default 2;`, "index.ts": `import value from "local-pkg";import {number} from ` + strconv.Quote(server.URL+"/redirect") + `;Deno.serve(()=>Response.json({number:number*value}));`}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(source, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := Bundle(ctx, BundleOptions{Entrypoint: filepath.Join(source, "index.ts"), Deno: deno})
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if destination := os.Getenv("TEST_BYONM_REMOTE_ARCHIVE"); destination != "" {
		if err = os.WriteFile(destination, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	a, err = Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "out")
	entry, err := a.Extract(output, "")
	if err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(output, "probe.ts")
	if err = os.WriteFile(harness, []byte(`Deno.serve=(handler)=>{handler(new Request("http://localhost")).text().then(console.log);return {};}; await import(`+strconv.Quote((&url.URL{Scheme: "file", Path: entry}).String())+`);`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(output, "deno.json"), "--import-map", filepath.Join(output, "import-map.json"), harness)
	cmd.Env = bundleEnvironment(t.TempDir())
	result, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(result)) != `{"number":42}` {
		t.Fatalf("offline remote conversion: %v %s", err, result)
	}
}
