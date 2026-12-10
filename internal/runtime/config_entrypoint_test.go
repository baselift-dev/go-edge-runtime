package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEntrypointUsesPackageJSONMain(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"main":"meow.js","type":"commonjs"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "meow.js"), []byte("module.exports = {};"), 0600); err != nil {
		t.Fatal(err)
	}
	gotRoot, gotEntry, err := entrypoint(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if gotRoot != root || gotEntry != filepath.Join(root, "meow.js") {
		t.Fatalf("entrypoint = (%q, %q), want (%q, %q)", gotRoot, gotEntry, root, filepath.Join(root, "meow.js"))
	}
}
