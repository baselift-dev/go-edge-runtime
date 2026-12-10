package runtime

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestImportMapSourceInlineDataURL(t *testing.T) {
	root := t.TempDir()
	jsonText := `{"imports":{"alias":"./dep.ts"}}`
	source := "data:" + url.PathEscape(jsonText) + "?" + url.QueryEscape(root)
	got, base, err := importMapSource(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != jsonText {
		t.Fatalf("inline source = %q, want %q", got, jsonText)
	}
	wantBase := "file://" + filepath.ToSlash(root) + "/"
	if base.String() != wantBase {
		t.Fatalf("inline base = %q, want %q", base, wantBase)
	}
}

func TestEngineImportMapInlineDataURL(t *testing.T) {
	root := t.TempDir()
	bootstrap := t.TempDir()
	entry := filepath.Join(root, "index.ts")
	if err := os.WriteFile(entry, []byte("export const value = 1;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	jsonText := `{"imports":{"alias":"./dep.ts"}}`
	source := "data:" + url.PathEscape(jsonText) + "?" + url.QueryEscape(root)
	path, err := engineImportMap(root, "", t.TempDir(), bootstrap, entry, map[string]any{"importMapPath": source})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var object struct {
		Imports map[string]string `json:"imports"`
	}
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	want := (&url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(root, "dep.ts"))}).String()
	if object.Imports["alias"] != want {
		t.Fatalf("alias = %q, want %q", object.Imports["alias"], want)
	}
}
