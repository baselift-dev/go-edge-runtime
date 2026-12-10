package eszip

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticMetadataSeparatesOpaqueAssetsFromCode(t *testing.T) {
	for _, entry := range []string{"a.ts", "file:///app/functions/assets/index.ts"} {
		for _, vfs := range []*VFS{nil, {Root: "node_modules"}} {
			keys := []string{"static:a", "static:assets/data.txt", "static:/app/functions/assets/a%20b.bin", "static:a"}
			data, err := metadataWithAssets(entry, vfs, keys)
			if err != nil {
				t.Fatal(err)
			}
			a := &Archive{Modules: []Module{{Specifier: MetadataKey, Kind: 3, Source: data}, {Specifier: "assets/data.txt", Kind: 0, Source: []byte("code is separate")}}}
			for _, key := range keys {
				a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3, Source: []byte("opaque " + key)})
			}
			assets, err := a.StaticAssets()
			if err != nil {
				t.Fatal(err)
			}
			if len(assets) != 3 || assets[2].Path != "app/functions/assets/a b.bin" || string(assets[1].Source) != "opaque static:assets/data.txt" {
				t.Fatalf("unexpected assets: %#v", assets)
			}
			if got, ok := metadataEntrypoint(data); !ok || got != entry {
				t.Fatalf("entry %q %v", got, ok)
			}
			if actual, err := a.VirtualFileSystem(); err != nil || (actual == nil) != (vfs == nil) {
				t.Fatalf("VFS option: %#v %v", actual, err)
			}
		}
	}
}

func TestStaticExtractionCannotOverwriteSourceOrFollowExistingDirectory(t *testing.T) {
	parent := t.TempDir()
	modules := filepath.Join(parent, "modules")
	if err := os.Mkdir(modules, 0700); err != nil {
		t.Fatal(err)
	}
	code := filepath.Join(modules, "index.ts")
	if err := os.WriteFile(code, []byte("compiled source"), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := metadataWithAssets("index.ts", nil, []string{"static:index.ts"})
	a := &Archive{Modules: []Module{{Specifier: MetadataKey, Kind: 3, Source: data}, {Specifier: "static:index.ts", Kind: 3, Source: []byte("raw static source")}}}
	dest := filepath.Join(parent, "assets")
	lookup, err := a.ExtractStaticAssets(dest, modules)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(lookup[code])
	if err != nil || string(got) != "raw static source" {
		t.Fatalf("asset: %s %v", got, err)
	}
	got, err = os.ReadFile(code)
	if err != nil || string(got) != "compiled source" {
		t.Fatalf("code overwritten: %s %v", got, err)
	}
	if _, err = a.ExtractStaticAssets(dest, modules); err == nil {
		t.Fatal("reused output directory")
	}
	link := filepath.Join(parent, "asset-link")
	if err = os.Symlink(modules, link); err != nil {
		t.Fatal(err)
	}
	if _, err = a.ExtractStaticAssets(link, modules); err == nil {
		t.Fatal("followed preexisting symlink")
	}
}

func TestStaticMetadataRejectsCorruptionAndMissingResources(t *testing.T) {
	for _, keys := range [][]string{{"static:../outside"}, {"static:file:///../../outside"}, {"static:a", "static:dir/../a"}, {"static:https://example.com/file"}, {"static:file://remote/file"}, {"not-static:a"}, {"static:"}} {
		data, err := metadataWithAssets("entry.ts", nil, keys)
		if err != nil {
			t.Fatal(err)
		}
		a := &Archive{Modules: []Module{{Specifier: MetadataKey, Kind: 3, Source: data}}}
		for _, key := range keys {
			a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3})
		}
		if _, err := a.StaticAssets(); err == nil {
			t.Fatalf("accepted invalid keys %q", keys)
		}
	}
	for _, kind := range []byte{0, 1, 2, 4} {
		data, _ := metadataWithAssets("entry.ts", nil, []string{"static:asset"})
		a := &Archive{Modules: []Module{{Specifier: MetadataKey, Kind: 3, Source: data}, {Specifier: "static:asset", Kind: kind}}}
		if _, err := a.StaticAssets(); err == nil {
			t.Fatalf("accepted kind %d", kind)
		}
	}
	data, _ := metadataWithAssets("entry.ts", nil, []string{"static:missing"})
	a := &Archive{Modules: []Module{{Specifier: MetadataKey, Kind: 3, Source: data}}}
	if _, err := a.StaticAssets(); err == nil || !strings.Contains(err.Error(), "no opaque module") {
		t.Fatalf("missing resource: %v", err)
	}
	for _, offset := range []int{44, 48} {
		b := append([]byte(nil), data...)
		binary.LittleEndian.PutUint32(b[len(b)-120+offset:], 0x7fffffff)
		a.Modules[0].Source = b
		if _, err := a.StaticAssets(); err == nil {
			t.Fatalf("accepted bad vector offset %d", offset)
		}
	}
}
