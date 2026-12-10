package eszip

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Extract BYONM's local filesystem before resolving archive modules. Unlike the
// managed npm cache, paths here are relative to the archived workspace root.
// The destination is new, all names were validated by VirtualFileSystem, and
// files are created before any links so archive writes cannot traverse a link.
func (a *Archive) extractBYONM(destination string) (map[string]string, error) {
	vfs, err := a.VirtualFileSystem()
	if err != nil {
		return nil, err
	}
	if vfs == nil {
		return nil, fmt.Errorf("BYONM archive has no virtual filesystem")
	}
	relative := func(name string) (string, error) {
		if name == vfs.Root {
			return ".", nil
		}
		if !strings.HasPrefix(name, vfs.Root+"/") {
			return "", fmt.Errorf("BYONM path outside VFS root")
		}
		return strings.TrimPrefix(name, vfs.Root+"/"), nil
	}
	modules := map[string][]byte{}
	for _, m := range a.Modules {
		modules[m.Specifier] = m.Source
	}
	for _, name := range vfs.Directories {
		rel, err := relative(name)
		if err != nil {
			return nil, err
		}
		if err = os.MkdirAll(filepath.Join(destination, filepath.FromSlash(rel)), 0700); err != nil {
			return nil, err
		}
	}
	paths := map[string]string{}
	for _, file := range vfs.Files {
		rel, err := relative(file.Path)
		if err != nil {
			return nil, err
		}
		target := filepath.Join(destination, filepath.FromSlash(rel))
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(modules[file.Key])
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		paths[rel] = target
	}
	for _, link := range vfs.Links {
		name, err := relative(link.Path)
		if err != nil {
			return nil, err
		}
		target, err := relative(link.Target)
		if err != nil {
			return nil, err
		}
		full := filepath.Join(destination, filepath.FromSlash(name))
		rel, err := filepath.Rel(filepath.Dir(full), filepath.Join(destination, filepath.FromSlash(target)))
		if err != nil {
			return nil, err
		}
		if err = os.Symlink(rel, full); err != nil {
			return nil, err
		}
	}
	// Engine configuration belongs to the private extraction, outside application
	// access. Archived configuration is recovered separately from resolver metadata.
	config, err := os.OpenFile(filepath.Join(destination, "deno.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	_, err = config.Write([]byte(`{"nodeModulesDir":"manual"}`))
	closeErr := config.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return paths, nil
}

// PackageDirectories returns only archived node_modules directories. The user
// filesystem facade still verifies a real package.json and confines real paths
// to these directories; the surrounding function source is never authorized.
func (a *Archive) PackageDirectories(destination string) ([]string, error) {
	byonm, err := a.unbundleByonm()
	if err != nil {
		return nil, err
	}
	if !byonm {
		return nil, nil
	}
	vfs, err := a.VirtualFileSystem()
	if err != nil {
		return nil, err
	}
	if vfs == nil {
		return nil, fmt.Errorf("BYONM archive has no virtual filesystem")
	}
	var dirs []string
	for _, name := range vfs.Directories {
		if filepath.Base(name) != "node_modules" {
			continue
		}
		rel := strings.TrimPrefix(name, vfs.Root+"/")
		if rel == name {
			return nil, fmt.Errorf("BYONM package directory outside workspace")
		}
		dirs = append(dirs, filepath.Join(destination, filepath.FromSlash(rel)))
	}
	return dirs, nil
}
