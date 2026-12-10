package eszip

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type unbundleFile struct {
	name   string
	source []byte
}

// Unbundle implements the public CLI extraction contract. The immutable engine
// loader continues to use Extract with a fresh private root and its import map.
func (a *Archive) Unbundle(destination string) error {
	files, dirs, err := a.unbundleFiles()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(destination, 0777); err != nil {
		return err
	}
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()
	mkdir := func(name string) error {
		prefix := ""
		for _, part := range strings.Split(filepath.ToSlash(name), "/") {
			if part == "" || part == "." {
				continue
			}
			prefix = filepath.Join(prefix, part)
			if err := root.Mkdir(prefix, 0777); err != nil {
				info, statErr := root.Stat(prefix)
				if statErr != nil || !info.IsDir() {
					return err
				}
			}
		}
		return nil
	}
	for _, dir := range dirs {
		if err := mkdir(dir); err != nil {
			return err
		}
	}
	for _, item := range files {
		if err := mkdir(filepath.Dir(item.name)); err != nil {
			return err
		}
		f, err := root.OpenFile(item.name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(item.source)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func unbundleFileSpecifier(s string) bool {
	if strings.HasPrefix(s, "file:") {
		return true
	}
	colon, slash := strings.IndexByte(s, ':'), strings.IndexByte(s, '/')
	if colon >= 0 && (slash < 0 || colon < slash) {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
	}
	return true
}
func unbundleLocalName(s string) string { return strings.TrimPrefix(s, "file://") }
func unbundleRelative(name, base string) (string, error) {
	rel, err := filepath.Rel(base, name)
	if err != nil {
		return "", err
	}
	if rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("unbundle path escapes output directory: %q", name)
	}
	return rel, nil
}
func (a *Archive) unbundleByonm() (bool, error) {
	var data []byte
	found := false
	for _, m := range a.Modules {
		if m.Specifier == VersionKey {
			switch string(m.Source) {
			case "1", "1.1", "2.0":
			default:
				return false, fmt.Errorf("unsupported Supabase ESZIP version %q", m.Source)
			}
		}
		if m.Specifier == MetadataKey {
			data = m.Source
			found = true
		}
	}
	if !found {
		return false, nil
	}
	if len(data) < 120 {
		return false, fmt.Errorf("invalid unbundle metadata")
	}
	base := len(data) - 120
	switch data[base+108] {
	case 0:
		return false, nil
	case 1:
	default:
		return false, fmt.Errorf("invalid node_modules metadata option")
	}
	r := archivedReader{data: data}
	// Vec<u8> requires no element alignment, unlike vectors of archive pointers.
	b, err := r.span(base+112, 8)
	if err != nil {
		return false, err
	}
	position := base + 112 + int(int32(binary.LittleEndian.Uint32(b)))
	payload, err := r.span(position, int(binary.LittleEndian.Uint32(b[4:])))
	if err != nil {
		return false, err
	}
	var variants map[string]json.RawMessage
	if err := json.Unmarshal(payload, &variants); err != nil {
		return false, err
	}
	if len(variants) != 1 {
		return false, fmt.Errorf("invalid node_modules metadata")
	}
	for name, raw := range variants {
		if string(raw) == "null" {
			return false, fmt.Errorf("invalid node_modules payload")
		}
		switch name {
		case "Byonm":
			var value struct {
				Root *string `json:"root_node_modules_dir"`
			}
			if err := json.Unmarshal(raw, &value); err != nil {
				return false, err
			}
			return true, nil
		case "Managed":
			var value struct {
				Root *string `json:"node_modules_dir"`
			}
			if err := json.Unmarshal(raw, &value); err != nil {
				return false, err
			}
			return false, nil
		default:
			return false, fmt.Errorf("unknown node_modules kind %q", name)
		}
	}
	return false, nil
}

func (a *Archive) unbundleFiles() ([]unbundleFile, []string, error) {
	byonm, err := a.unbundleByonm()
	if err != nil {
		return nil, nil, err
	}
	modules := make(map[string]Module, len(a.Modules))
	order := make([]string, 0, len(a.Modules))
	for _, m := range a.Modules {
		modules[m.Specifier] = m
		order = append(order, m.Specifier)
	}
	if byonm {
		vfs, err := a.VirtualFileSystem()
		if err != nil {
			return nil, nil, err
		}
		if vfs == nil {
			return nil, nil, nil
		}
		if len(vfs.Links) > 0 {
			return nil, nil, fmt.Errorf("found unexpected symlink: %s", vfs.Links[0].Path)
		}
		var files []unbundleFile
		var dirs []string
		for _, dir := range vfs.Directories {
			if dir == vfs.Root {
				continue
			}
			rel, err := unbundleRelative(dir, vfs.Root)
			if err != nil {
				return nil, nil, err
			}
			dirs = append(dirs, rel)
		}
		for _, file := range vfs.Files {
			rel, err := unbundleRelative(file.Path, vfs.Root)
			if err != nil {
				return nil, nil, err
			}
			files = append(files, unbundleFile{rel, modules[file.Key].Source})
		}
		return files, dirs, nil
	}
	lowest, count := "", int(^uint(0)>>1)
	for _, name := range order {
		if !unbundleFileSpecifier(name) {
			continue
		}
		components := 0
		for _, part := range strings.Split(name, "/") {
			if part != "" && part != "." {
				components++
			}
		}
		if components < count {
			lowest, count = name, components
		}
	}
	if lowest == "" {
		return nil, nil, fmt.Errorf("archive has no extractable file paths")
	}
	base := filepath.Dir(unbundleLocalName(lowest))
	// Native exposes each static: item through a file alias, including resources
	// that are not named in the metadata static list. Existing aliases are replaced.
	for _, m := range a.Modules {
		if !strings.HasPrefix(m.Specifier, "static:") {
			continue
		}
		u, err := url.Parse(m.Specifier)
		if err != nil {
			return nil, nil, err
		}
		path := u.EscapedPath()
		if u.Opaque != "" {
			path = u.Opaque
		}
		alias := "file://" + path
		if _, ok := modules[alias]; !ok {
			order = append(order, alias)
		}
		modules[alias] = Module{Specifier: alias, Redirect: m.Specifier}
	}
	resolve := func(name string) (string, Module, error) {
		seen := map[string]bool{}
		for {
			if seen[name] {
				return "", Module{}, fmt.Errorf("cyclic ESZIP redirect")
			}
			seen[name] = true
			m, ok := modules[name]
			if !ok {
				return "", Module{}, fmt.Errorf("missing ESZIP module %q", name)
			}
			if m.Redirect == "" {
				return name, m, nil
			}
			name = m.Redirect
		}
	}
	var files []unbundleFile
	consumed := map[string]bool{}
	for _, name := range order {
		if !unbundleFileSpecifier(name) {
			continue
		}
		rel, err := unbundleRelative(unbundleLocalName(name), base)
		if err != nil {
			return nil, nil, err
		}
		key, m, err := resolve(name)
		if err != nil {
			return nil, nil, err
		}
		if consumed[key] {
			return nil, nil, fmt.Errorf("ESZIP source is shared by multiple extraction paths: %s", key)
		}
		consumed[key] = true
		files = append(files, unbundleFile{rel, m.Source})
	}
	return files, nil, nil
}
