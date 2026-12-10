package eszip

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func unbundledFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(name)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}
func TestCLIUnbundleWritesRawSourcesAndStaticIntoExistingRoot(t *testing.T) {
	a := &Archive{Modules: []Module{
		{Specifier: "file:///app/src/index.ts", Source: []byte("compiled source"), SourceMap: []byte("separate map")},
		{Specifier: "file:///app/src/nested/util.ts", Source: []byte("util")},
		{Specifier: "https://fixture.invalid/remote.ts", Source: []byte("remote")},
		{Specifier: "static:/app/src/asset%20name.bin", Kind: 3, Source: []byte{0, 1, 255}},
	}}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.ts"), []byte("previous"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := a.Unbundle(root); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"index.ts": "compiled source", "nested/util.ts": "util", "asset%20name.bin": string([]byte{0, 1, 255})}
	if got := unbundledFiles(t, root); !reflect.DeepEqual(got, want) {
		t.Fatalf("files %#v", got)
	}
}
func TestCLIUnbundleRejectsEscapesAndExistingSymlinkOutsideRoot(t *testing.T) {
	for _, symlink := range []bool{false, true} {
		root := t.TempDir()
		outside := filepath.Join(root, "outside.txt")
		if err := os.WriteFile(outside, []byte("untouched"), 0600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "out")
		if err := os.Mkdir(output, 0755); err != nil {
			t.Fatal(err)
		}
		a := &Archive{Modules: []Module{{Specifier: "file:///app/index.ts", Source: []byte("source")}}}
		if symlink {
			if err := os.Symlink("../outside.txt", filepath.Join(output, "index.ts")); err != nil {
				t.Fatal(err)
			}
		} else {
			a.Modules = append(a.Modules, Module{Specifier: "static:/outside.txt", Kind: 3, Source: []byte("changed")})
		}
		if err := a.Unbundle(output); err == nil {
			t.Fatal("accepted root escape")
		}
		b, err := os.ReadFile(outside)
		if err != nil || string(b) != "untouched" {
			t.Fatalf("outside changed %q %v", b, err)
		}
	}
}
func TestCLIUnbundleNativeBYONM(t *testing.T) {
	data, err := os.ReadFile("testdata/native-byonm.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	byonm, err := a.unbundleByonm()
	if err != nil || !byonm {
		t.Fatalf("BYONM=%t %v", byonm, err)
	}
	root := t.TempDir()
	if err := a.Unbundle(root); err != nil {
		t.Fatal(err)
	}
	files := unbundledFiles(t, root)
	source := files["byonm/node_modules/local-pkg/index.js"]
	if !bytes.Equal([]byte(source), []byte("export default 'offline-byonm';\n")) {
		t.Fatalf("npm contents %q", source)
	}
	if _, ok := files["byonm/index.ts"]; !ok {
		t.Fatal("missing raw entrypoint")
	}
}

func TestCLIUnbundleRejectsUnknownVersionAndInvalidMetadata(t *testing.T) {
	for _, extra := range []Module{
		{Specifier: VersionKey, Kind: 3, Source: []byte("future")},
		{Specifier: MetadataKey, Kind: 3, Source: []byte{}},
	} {
		archive := &Archive{Modules: []Module{{Specifier: "app/index.ts", Source: []byte("source")}, extra}}
		if err := archive.Unbundle(t.TempDir()); err == nil {
			t.Errorf("accepted invalid %s", extra.Specifier)
		}
	}
}
