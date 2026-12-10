package eszip

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeArchiveAndIntegrity(t *testing.T) {
	data, err := os.ReadFile("testdata/native-hello.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Modules) != 3 || a.Modules[0].Specifier != "hello/index.ts" {
		t.Fatalf("native modules: %+v", a.Modules)
	}
	for _, kind := range []byte{0, 1, 2} {
		a.Checksum = kind
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again.Modules[0].Source, a.Modules[0].Source) {
			t.Fatal("source changed")
		}
		if kind != 0 {
			at := bytes.Index(b, []byte("Hello, World!"))
			b[at] ^= 1
			if _, err = Parse(b); err == nil {
				t.Fatal("corrupt source accepted")
			}
		}
	}
	for i := 0; i < len(data); i++ {
		if _, err := Parse(data[:i]); err == nil {
			t.Fatalf("truncated archive of %d bytes accepted", i)
		}
	}
}
func TestExtractionRejectsTraversalAndCollisions(t *testing.T) {
	for _, name := range []string{"../../outside.ts", "../outside.ts", "a/../../outside.ts", "a\\..\\outside.ts", "/absolute.ts", "a\x00b"} {
		a := &Archive{Modules: []Module{{Specifier: name, Source: []byte("bad")}}}
		if _, err := a.Extract(filepath.Join(t.TempDir(), "out"), ""); err == nil {
			t.Fatalf("unsafe name accepted: %q", name)
		}
	}
	a := &Archive{Modules: []Module{{Specifier: "foo.ts", Source: []byte("one")}, {Specifier: "a/../foo.ts", Source: []byte("two")}}}
	if _, err := a.Extract(filepath.Join(t.TempDir(), "out"), ""); err == nil {
		t.Fatal("path collision accepted")
	}
}
func FuzzParse(f *testing.F) {
	f.Add([]byte("ESZIP2.3"))
	data, _ := os.ReadFile("testdata/native-hello.eszip")
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = Parse(data) })
}

func TestMetadataEntrypointPrecedesExplicitOverride(t *testing.T) {
	data, err := os.ReadFile("testdata/native-hello.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := a.Extract(filepath.Join(t.TempDir(), "out"), "file:///missing/alternate.ts")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(entry) != "index.ts" {
		t.Fatalf("metadata entrypoint ignored: %s", entry)
	}
}
