package eszip

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type NPMPackage struct {
	ID           string
	Dependencies map[string]uint32
}

func npmNameParts(name string) ([]string, error) {
	parts := strings.Split(name, "/")
	if len(parts) > 2 || (len(parts) == 2 && !strings.HasPrefix(parts[0], "@")) {
		return nil, fmt.Errorf("invalid npm package name %q", name)
	}
	for _, part := range parts {
		if !vfsComponent(part) {
			return nil, fmt.Errorf("invalid npm package name %q", name)
		}
	}
	return parts, nil
}

// Rebuild a manual node_modules graph from native managed-cache VFS contents.
// Deno resolves exports, conditions, CommonJS and package subpaths itself; the
// host never substitutes a guessed package entrypoint or downloads missing files.
func (a *Archive) extractNPM(destination string) error {
	packages, err := a.NPMPackages()
	if err != nil {
		return err
	}
	if len(packages) == 0 {
		return nil
	}
	vfs, err := a.VirtualFileSystem()
	if err != nil {
		return err
	}
	if vfs == nil || vfs.Root != "node_modules" {
		return fmt.Errorf("unsupported npm VFS root")
	}
	modules := map[string][]byte{}
	for _, m := range a.Modules {
		modules[m.Specifier] = m.Source
	}
	for _, dir := range vfs.Directories {
		if err := os.MkdirAll(filepath.Join(destination, filepath.FromSlash(dir)), 0700); err != nil {
			return err
		}
	}
	write := func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(destination, filepath.FromSlash(name)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	for _, file := range vfs.Files {
		if err := write(file.Path, modules[file.Key]); err != nil {
			return err
		}
	}
	link := func(name, target string) error {
		full := filepath.Join(destination, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			return err
		}
		rel, err := filepath.Rel(filepath.Dir(full), filepath.Join(destination, filepath.FromSlash(target)))
		if err != nil {
			return err
		}
		if existing, statErr := os.Lstat(full); statErr == nil {
			if existing.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("npm dependency path collision: %s", name)
			}
			current, readErr := os.Readlink(full)
			if readErr != nil {
				return readErr
			}
			resolvedCurrent := filepath.Clean(filepath.Join(filepath.Dir(full), current))
			resolvedWanted := filepath.Clean(filepath.Join(destination, filepath.FromSlash(target)))
			if resolvedCurrent == resolvedWanted {
				return nil
			}
			return fmt.Errorf("conflicting npm peer dependency link: %s", name)
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
		return os.Symlink(rel, full)
	}
	for _, value := range vfs.Links {
		if err := link(value.Path, value.Target); err != nil {
			return err
		}
	}
	folders := make([]string, len(packages))
	copyOrdinals := map[string]int{}
	for i, p := range packages {
		name, version, _, err := npmPackageBase(p.ID)
		if err != nil {
			return err
		}
		baseID := name + "@" + version
		ordinal := copyOrdinals[baseID]
		copyOrdinals[baseID] = ordinal + 1
		folders[i] = npmArchivePrefix(name, version, ordinal)
		b, err := os.ReadFile(filepath.Join(destination, filepath.FromSlash(folders[i]), "package.json"))
		if err != nil {
			return fmt.Errorf("locate npm package %s: %w", p.ID, err)
		}
		var pkg struct{ Name, Version string }
		if err := json.Unmarshal(b, &pkg); err != nil {
			return err
		}
		if pkg.Name != name || pkg.Version != version {
			return fmt.Errorf("npm snapshot and package.json mismatch: %s", p.ID)
		}
	}
	for i, p := range packages {
		for name, index := range p.Dependencies {
			if _, err := npmNameParts(name); err != nil {
				return err
			}
			if err := link(path.Join(folders[i], "node_modules", name), folders[index]); err != nil {
				return err
			}
		}
	}
	// Aliases allow two different versions of a root package to coexist. Deno's
	// manual resolver matches npm requests against these exact dependency values.
	roots := make([]string, 0, len(a.NPMRoots))
	for name := range a.NPMRoots {
		roots = append(roots, name)
	}
	sort.Strings(roots)
	dependencies := map[string]string{}
	for i, name := range roots {
		index := a.NPMRoots[name]
		alias := fmt.Sprintf("go-edge-npm-%d", i)
		_, _, baseID, err := npmPackageBase(packages[index].ID)
		if err != nil {
			return err
		}
		// Peer-resolution context is an ESZIP graph identity, not an npm
		// registry version. Deno's package.json resolver accepts the physical
		// name@version request and reconstructs the peer graph from the nested
		// package links; passing the context suffix as a registry version makes
		// the package impossible to resolve.
		dependencies[alias] = "npm:" + baseID
		if err := link(path.Join("node_modules", alias), folders[index]); err != nil {
			return err
		}
	}
	data, _ := json.Marshal(map[string]any{"private": true, "dependencies": dependencies})
	if err := write("package.json", data); err != nil {
		return err
	}
	return write("deno.json", []byte(`{"nodeModulesDir":"manual"}`))
}

// ESZIP's npm frame is a sequence of length-prefixed package IDs and dependency
// name/index pairs. Root requests are separate type-2 module-header entries.
func (a *Archive) NPMPackages() ([]NPMPackage, error) {
	c := &cursor{data: a.NPMSnapshot}
	var packages []NPMPackage
	ids := map[string]bool{}
	for c.pos < len(c.data) && c.err == nil {
		p := NPMPackage{ID: c.str(), Dependencies: map[string]uint32{}}
		if p.ID == "" || ids[p.ID] {
			return nil, fmt.Errorf("invalid or duplicate npm package ID %q", p.ID)
		}
		ids[p.ID] = true
		count := c.u32()
		if count > (len(c.data)-c.pos)/8 {
			return nil, fmt.Errorf("invalid npm dependency count")
		}
		for i := 0; i < count && c.err == nil; i++ {
			name := c.str()
			if name == "" {
				return nil, fmt.Errorf("empty npm dependency name")
			}
			if _, exists := p.Dependencies[name]; exists {
				return nil, fmt.Errorf("duplicate npm dependency %q", name)
			}
			p.Dependencies[name] = uint32(c.u32())
		}
		packages = append(packages, p)
	}
	if c.err != nil {
		return nil, fmt.Errorf("invalid npm snapshot: %w", c.err)
	}
	for _, p := range packages {
		for name, index := range p.Dependencies {
			if uint64(index) >= uint64(len(packages)) {
				return nil, fmt.Errorf("npm dependency %s in %s has missing index %d", name, p.ID, index)
			}
		}
	}
	for name, index := range a.NPMRoots {
		if uint64(index) >= uint64(len(packages)) {
			return nil, fmt.Errorf("npm root %s has missing index %d", name, index)
		}
	}
	return packages, nil
}
