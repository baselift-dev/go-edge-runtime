package eszip

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func bundleEnvironment(cache string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "DENO_DIR=") {
			env = append(env, value)
		}
	}
	return append(env, "DENO_DIR="+cache)
}

// Deno 2.1.4 writes inline source maps followed by its private cache checksum
// trailer. The map identifies the original URL for file/HTTP/JSR/data modules;
// no assumptions about the engine's platform-specific cache filenames are needed.
func readEmittedModules(root string) (map[string]Module, error) {
	result := map[string]Module{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if os.IsNotExist(err) && path == root {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		trailer := bytes.LastIndex(data, []byte("\n// denoCacheMetadata="))
		if trailer < 0 {
			return fmt.Errorf("invalid Deno compiler cache entry %s", path)
		}
		data = data[:trailer]
		marker := []byte("//# sourceMappingURL=data:application/json;base64,")
		at := bytes.LastIndex(data, marker)
		if at < 0 {
			return fmt.Errorf("Deno compiler output has no inline source map: %s", path)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data[at+len(marker):])))
		if err != nil {
			return fmt.Errorf("decode Deno source map: %w", err)
		}
		var sourceMap struct {
			Sources []string `json:"sources"`
		}
		if err := json.Unmarshal(raw, &sourceMap); err != nil {
			return fmt.Errorf("decode Deno source map: %w", err)
		}
		if len(sourceMap.Sources) != 1 {
			return fmt.Errorf("unexpected Deno source map source count: %d", len(sourceMap.Sources))
		}
		name := sourceMap.Sources[0]
		if _, exists := result[name]; exists {
			return fmt.Errorf("duplicate compiler output for %s", name)
		}
		result[name] = Module{Specifier: name, Source: bytes.Clone(data[:at]), SourceMap: raw}
		return nil
	})
	return result, err
}
