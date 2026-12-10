package eszip

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

type archivedWorkspace struct {
	ImportMap *struct {
		Specifier string `json:"specifier"`
		JSON      string `json:"json"`
	} `json:"import_map"`
	Packages []struct {
		RelativeBase string            `json:"relative_base"`
		Name         string            `json:"name"`
		Version      *string           `json:"version"`
		Exports      map[string]string `json:"exports"`
	} `json:"jsr_pkgs"`
	PackageJSONs      map[string]json.RawMessage `json:"package_jsons"`
	PackageResolution string                     `json:"pkg_json_resolution"`
}

func (a *Archive) workspaceMetadata() (*archivedWorkspace, error) {
	for _, m := range a.Modules {
		if m.Specifier != MetadataKey {
			continue
		}
		if len(m.Source) < 120 {
			return nil, fmt.Errorf("invalid workspace metadata")
		}
		base := len(m.Source) - 120
		if m.Source[base+16] == 0 {
			return nil, nil
		}
		if m.Source[base+16] != 1 {
			return nil, fmt.Errorf("invalid workspace metadata option")
		}
		r := archivedReader{data: m.Source}
		b, _ := r.span(base+20, 8)
		p := base + 20 + int(int32(binary.LittleEndian.Uint32(b)))
		data, err := r.span(p, int(binary.LittleEndian.Uint32(b[4:])))
		if err != nil {
			return nil, err
		}
		var workspace archivedWorkspace
		if err = json.Unmarshal(data, &workspace); err != nil {
			return nil, err
		}
		return &workspace, nil
	}
	return nil, nil
}

// Restore the resolver's import map at the private extraction root. Both map
// keys and values are rebased from the ORIGINAL map URL; scopes use that same
// base. Local workspace exports are graph entries, never registry fallbacks.
func (a *Archive) extractedResolver(destination string, imports map[string]string) (map[string]any, error) {
	workspace, err := a.workspaceMetadata()
	if err != nil {
		return nil, err
	}
	scopes := map[string]map[string]string{}
	if workspace == nil {
		return map[string]any{"imports": imports, "scopes": scopes}, nil
	}
	local := func(name string) (string, error) {
		rel, err := safePath(name)
		if err != nil {
			return "", err
		}
		value := (&url.URL{Scheme: "file", Path: filepath.Join(destination, rel)}).String()
		if strings.HasSuffix(name, "/") {
			value += "/"
		}
		return value, nil
	}
	if m := workspace.ImportMap; m != nil {
		mapURL, err := local(m.Specifier)
		if err != nil {
			return nil, err
		}
		base, _ := url.Parse(mapURL)
		resolve := func(value string) (string, error) {
			if mapped, ok := imports[value]; ok && strings.Contains(value, ":") {
				return mapped, nil
			}
			u, err := url.Parse(value)
			if err != nil {
				return "", err
			}
			if strings.HasPrefix(value, ".") || strings.HasPrefix(value, "/") {
				resolved := base.ResolveReference(u)
				// An absolute original file URL is handled by the archive's module map;
				// relative map paths are confined to the captured workspace.
				rel, err := filepath.Rel(destination, resolved.Path)
				if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
					return "", fmt.Errorf("workspace import escapes archive root: %q", value)
				}
				return resolved.String(), nil
			}
			if u.Scheme == "file" {
				return "", fmt.Errorf("workspace import references a file absent from the archive: %q", value)
			}
			return value, nil
		}
		var object struct {
			Imports map[string]string
			Scopes  map[string]map[string]string
		}
		if err = json.Unmarshal([]byte(m.JSON), &object); err != nil {
			return nil, err
		}
		values := func(input map[string]string) (map[string]string, error) {
			result := map[string]string{}
			for k, v := range input {
				key, e := resolve(k)
				if e != nil {
					return nil, e
				}
				value, e := resolve(v)
				if e != nil {
					return nil, e
				}
				result[key] = value
			}
			return result, nil
		}
		entries, e := values(object.Imports)
		if e != nil {
			return nil, e
		}
		for k, v := range entries {
			imports[k] = v
		}
		for scope, input := range object.Scopes {
			u, e := url.Parse(scope)
			if e != nil {
				return nil, e
			}
			key := base.ResolveReference(u).String()
			v, e := values(input)
			if e != nil {
				return nil, e
			}
			scopes[key] = v
		}
	}
	for _, pkg := range workspace.Packages {
		for export, target := range pkg.Exports {
			key := pkg.Name
			if export != "." {
				if !strings.HasPrefix(export, "./") {
					return nil, fmt.Errorf("invalid workspace export")
				}
				key += "/" + strings.TrimPrefix(export, "./")
			}
			if !strings.HasPrefix(target, "./") {
				return nil, fmt.Errorf("invalid workspace target")
			}
			value, err := local(strings.TrimSuffix(pkg.RelativeBase, "/") + "/" + target)
			if err != nil {
				return nil, err
			}
			if _, exists := imports[key]; !exists {
				imports[key] = value
			}
		}
	}
	return map[string]any{"imports": imports, "scopes": scopes}, nil
}
