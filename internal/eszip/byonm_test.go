package eszip

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestNativeBYONMOfflineExecution(t *testing.T) {
	b, err := os.ReadFile("testdata/native-byonm.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "extracted")
	entry, err := a.Extract(root, "")
	if err != nil {
		t.Fatal(err)
	}
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	cmd := exec.Command(deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(root, "deno.json"), entry)
	cmd.Env = bundleEnvironment(t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "offline-byonm" {
		t.Fatalf("%v %s", err, out)
	}
}

func TestNativeBYONMScopedImportMap(t *testing.T) {
	b, err := os.ReadFile("testdata/native-byonm-mapped.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "out")
	entry, err := a.Extract(root, "")
	if err != nil {
		t.Fatal(err)
	}
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required")
	}
	// Intercept registration, then call the unchanged native-produced handler.
	harness := filepath.Join(root, "probe.ts")
	source := `Deno.serve = (handler) => {handler(new Request("http://localhost")).text().then(console.log); return {};}; await import(` + strconv.Quote((&url.URL{Scheme: "file", Path: entry}).String()) + `);`
	if err = os.WriteFile(harness, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(root, "deno.json"), "--import-map", filepath.Join(root, "import-map.json"), harness)
	cmd.Env = bundleEnvironment(t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != `{"value":"offline-byonm","root":"root","scope":"scope"}` {
		t.Fatalf("scoped imports: %v %s", err, out)
	}
}

func TestBYONMRejectsResolverEscapesAndControlFileCollisions(t *testing.T) {
	for _, target := range []string{"../../xx", "file:///etc/hostname"} {
		b, err := os.ReadFile("testdata/native-byonm-mapped.eszip")
		if err != nil {
			t.Fatal(err)
		}
		a, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		workspace, err := a.workspaceMetadata()
		if err != nil {
			t.Fatal(err)
		}
		workspace.ImportMap.JSON = strings.ReplaceAll(workspace.ImportMap.JSON, "./dep.ts", target)
		raw, err := json.Marshal(workspace)
		if err != nil {
			t.Fatal(err)
		}
		vfs, err := a.VirtualFileSystem()
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := metadataWithResolver("mapped/index.ts", vfs, nil, raw, []byte(`{"Byonm":{"root_node_modules_dir":"mapped/node_modules/"}}`))
		if err != nil {
			t.Fatal(err)
		}
		for i := range a.Modules {
			if a.Modules[i].Specifier == MetadataKey {
				a.Modules[i].Source = metadata
			}
		}
		if _, err = a.Extract(filepath.Join(t.TempDir(), "out"), ""); err == nil {
			t.Fatalf("resolver escape accepted: %s", target)
		}
	}
	for _, name := range []string{"deno.json", "import-map.json"} {
		a := &Archive{Modules: []Module{{Specifier: "vfs://0", Kind: 3, Source: []byte("payload")}}}
		vfs := &VFS{Root: "root", Directories: []string{"root"}, Files: []VFSFile{{Path: "root/" + name, Key: "vfs://0", Size: 7}}}
		metadata, err := metadataWithResolver(name, vfs, nil, nil, []byte(`{"Byonm":{"root_node_modules_dir":null}}`))
		if err != nil {
			t.Fatal(err)
		}
		a.Modules = append(a.Modules, Module{Specifier: MetadataKey, Kind: 3, Source: metadata})
		if _, err = a.Extract(filepath.Join(t.TempDir(), "out"), ""); err == nil {
			t.Fatalf("control file collision accepted: %s", name)
		}
	}
}

func TestNativeBYONMSymlinkMetadataRoundTrip(t *testing.T) {
	for _, fixture := range []struct{ name, root, link string }{{"native-byonm-symlink.eszip", "symlink", "linked"}, {"native-byonm-long-link.eszip", "long", "linked-package"}} {
		t.Run(fixture.name, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + fixture.name)
			if err != nil {
				t.Fatal(err)
			}
			a, err := Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			vfs, err := a.VirtualFileSystem()
			if err != nil {
				t.Fatal(err)
			}
			if len(vfs.Links) != 1 {
				t.Fatal(vfs.Links)
			}
			metadata, err := metadataWithResolver(fixture.root+"/index.ts", vfs, nil, nil, []byte(`{"Byonm":{"root_node_modules_dir":"`+fixture.root+`/node_modules/"}}`))
			if err != nil {
				t.Fatal(err)
			}
			for i := range a.Modules {
				if a.Modules[i].Specifier == MetadataKey {
					a.Modules[i].Source = metadata
				}
			}
			got, err := a.VirtualFileSystem()
			if err != nil || !reflect.DeepEqual(got, vfs) {
				t.Fatalf("VFS differs: %v\n%v\n%v", err, got, vfs)
			}
			root := filepath.Join(t.TempDir(), "out")
			if _, err = a.Extract(root, ""); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(root, fixture.root, "node_modules", fixture.link, "index.js"))
			if err != nil || string(data) != "export default 'symlink';\n" {
				t.Fatalf("symlink data: %v %s", err, data)
			}
		})
	}
}
