package runtime

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func fileURL(path string) string { return (&url.URL{Scheme: "file", Path: path}).String() }

func configSetsNodeModules(path string) bool {
	if path == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(stripJSONC(raw), &object) != nil {
		return false
	}
	_, ok := object["nodeModulesDir"]
	return ok
}

// importMapSource loads the two import-map forms accepted by the native
// runtime's worker context: a filesystem path (including file:// URLs) and an
// inline data: URL. The returned base is the URL against which relative map
// keys and targets are resolved. Native uses the containing directory for a
// file map and the current directory (or the data URL query) for an inline
// map.
func importMapSource(source string) ([]byte, *url.URL, error) {
	if strings.HasPrefix(source, "data:") {
		u, err := url.Parse(source)
		if err != nil {
			return nil, nil, err
		}
		payload := u.Opaque
		if i := strings.IndexByte(payload, ','); i >= 0 {
			encoding := payload[:i]
			payload = payload[i+1:]
			if strings.HasSuffix(encoding, ";base64") {
				decoded, decodeErr := base64.StdEncoding.DecodeString(payload)
				if decodeErr != nil {
					return nil, nil, fmt.Errorf("decode inline import map: %w", decodeErr)
				}
				payload = string(decoded)
			}
		}
		payload, err = url.PathUnescape(payload)
		if err != nil {
			return nil, nil, fmt.Errorf("decode inline import map: %w", err)
		}
		baseDir, err := os.Getwd()
		if err != nil {
			return nil, nil, err
		}
		if u.RawQuery != "" {
			baseDir, err = url.QueryUnescape(u.RawQuery)
			if err != nil {
				return nil, nil, fmt.Errorf("decode inline import map base: %w", err)
			}
			if strings.HasPrefix(baseDir, "file://") {
				baseURL, parseErr := url.Parse(baseDir)
				if parseErr != nil || baseURL.Scheme != "file" {
					return nil, nil, fmt.Errorf("invalid inline import map base %q", baseDir)
				}
				baseDir = baseURL.Path
			}
		}
		baseDir, err = filepath.Abs(filepath.FromSlash(baseDir))
		if err != nil {
			return nil, nil, err
		}
		base := (&url.URL{Scheme: "file", Path: filepath.ToSlash(baseDir) + "/"})
		return []byte(payload), base, nil
	}

	path := source
	if parsed, err := url.Parse(source); err == nil && parsed.Scheme == "file" {
		path = parsed.Path
	}
	path, err := filepath.Abs(filepath.FromSlash(path))
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	base := (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)})
	return data, base, nil
}

func discoversPackageJSON(root string) bool {
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		root = filepath.Dir(root)
	}
	for path := root; ; path = filepath.Dir(path) {
		if info, err := os.Stat(filepath.Join(path, "package.json")); err == nil && info.Mode().IsRegular() {
			return true
		}
		if path == filepath.Dir(path) {
			return false
		}
	}
}

// Overlay native builtin adaptations while preserving application imports and
// scoped import maps. The engine's own modules resolve the unmodified builtins.
func engineImportMap(root, configPath, dir, bootstrapDir, entry string, context map[string]any) (string, error) {
	imports := map[string]string{}
	scopes := map[string]map[string]string{}
	source, _ := context["importMapPath"].(string)
	if source == "" {
		source = configPath
	}
	if source != "" {
		raw, base, err := importMapSource(source)
		if err != nil {
			return "", err
		}
		var object struct {
			Imports   map[string]string
			Scopes    map[string]map[string]string
			ImportMap string
		}
		if err = json.Unmarshal(stripJSONC(raw), &object); err != nil {
			return "", fmt.Errorf("parse import map %s: %w", source, err)
		}
		if object.ImportMap != "" && source == configPath {
			parsed, e := url.Parse(object.ImportMap)
			if e != nil {
				return "", e
			}
			if parsed.IsAbs() && parsed.Scheme != "file" && parsed.Scheme != "data" {
				return "", fmt.Errorf("remote config import maps are not implemented")
			}
			if parsed.Scheme == "data" {
				copyContext := map[string]any{"importMapPath": object.ImportMap}
				return engineImportMap(root, "", dir, bootstrapDir, entry, copyContext)
			}
			if parsed.Scheme == "file" {
				copyContext := map[string]any{"importMapPath": object.ImportMap}
				return engineImportMap(root, "", dir, bootstrapDir, entry, copyContext)
			}
			copyContext := map[string]any{"importMapPath": filepath.Join(filepath.Dir(configPath), object.ImportMap)}
			return engineImportMap(root, "", dir, bootstrapDir, entry, copyContext)
		}
		resolve := func(s string) string {
			if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") {
				u, e := url.Parse(s)
				if e == nil {
					return base.ResolveReference(u).String()
				}
			}
			return s
		}
		for key, value := range object.Imports {
			imports[resolve(key)] = resolve(value)
		}
		for scope, values := range object.Scopes {
			u, e := url.Parse(scope)
			if e != nil {
				return "", e
			}
			target := base.ResolveReference(u).String()
			scopes[target] = map[string]string{}
			for key, value := range values {
				scopes[target][resolve(key)] = resolve(value)
			}
		}
	}
	adaptations := map[string]string{
		"node:fs":          "node-fs.js",
		"node:fs/promises": "node-fs-promises.js",
		"node:net":         "node-net.js",
		"node:http":        "node-http.js",
		"node:https":       "node-https.js",
		"node:tls":         "node-tls.js",
		"node:http2":       "node-http2.js",
	}
	for specifier, name := range adaptations {
		imports[specifier] = fileURL(filepath.Join(bootstrapDir, name))
	}
	imports["go-edge-user-entry"] = fileURL(entry)
	// Most-specific application scopes must not bypass the same FS adaptation.
	for _, values := range scopes {
		for specifier, target := range imports {
			if _, ok := adaptations[specifier]; ok {
				values[specifier] = target
			}
		}
	}
	for _, name := range []string{"bootstrap.js", "runtime-init.js", "runtime-entry.js", "filesystem.js", "node-loopback.js", "node-http2.js", "node-https.js", "node-http.js", "node-net.js", "node-tls.js", "node-fs-promises.js", "node-fs.js", "permissions.js", "ai.js"} {
		builtins := map[string]string{}
		for specifier := range adaptations {
			builtins[specifier] = specifier
		}
		scopes[fileURL(filepath.Join(bootstrapDir, name))] = builtins
	}
	raw, err := json.Marshal(map[string]any{"imports": imports, "scopes": scopes})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "engine-import-map.json")
	return path, os.WriteFile(path, raw, 0600)
}

// JSONC configuration preserves quoted URLs and escaped quotes while removing
// line/block comments and trailing commas outside strings.
func stripJSONC(data []byte) []byte {
	out := append([]byte(nil), data...)
	quoted, escaped := false, false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		if c == '"' {
			quoted = true
			continue
		}
		if c == '/' && i+1 < len(out) {
			if out[i+1] == '/' {
				for i < len(out) && out[i] != '\n' {
					out[i] = ' '
					i++
				}
			} else if out[i+1] == '*' {
				out[i] = ' '
				i++
				out[i] = ' '
				for i+1 < len(out) {
					i++
					if out[i] == '*' && i+1 < len(out) && out[i+1] == '/' {
						out[i] = ' '
						i++
						out[i] = ' '
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
				}
			}
		}
	}
	quoted, escaped = false, false
	for i, c := range out {
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		if c == '"' {
			quoted = true
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\n' || out[j] == '\r' || out[j] == '\t') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				out[i] = ' '
			}
		}
	}
	return out
}
