package eszip

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

func bundleStandalone(ctx context.Context, o BundleOptions, graph moduleGraph, entry, deno, cache string, environment, args []string) (*Archive, error) {
	// Reuse only the installed independent compiler runtime, not another graph's
	// module cache. The temporary executable is never launched.
	if shared := os.Getenv("DENO_COMPILE_CACHE"); shared != "" {
		shared, err := filepath.Abs(shared)
		if err != nil {
			return nil, err
		}
		if err = os.Symlink(filepath.Join(shared, "dl"), filepath.Join(cache, "dl")); err != nil {
			return nil, err
		}
	}
	binary := filepath.Join(cache, "edge-bundle-compiler")
	flags := []string{"compile", "--no-code-cache", "--no-check", "--output=" + binary}
	cmd := exec.CommandContext(ctx, deno, append(flags, args...)...)
	cmd.Env = environment
	cmd.Dir = filepath.Dir(entry)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("compile BYONM archive: %w", err)
	}
	sections, err := readStandalone(binary)
	if err != nil {
		return nil, err
	}
	if len(sections[1]) != 0 {
		return nil, fmt.Errorf("standalone conversion expected a BYONM graph")
	}
	var metadata standaloneMetadata
	if err = json.Unmarshal(sections[0], &metadata); err != nil {
		return nil, err
	}
	var node map[string]json.RawMessage
	if err = json.Unmarshal(metadata.NodeModules, &node); err != nil {
		return nil, err
	}
	if len(node) != 1 || node["Byonm"] == nil {
		return nil, fmt.Errorf("standalone conversion expected BYONM metadata")
	}
	a := &Archive{}
	switch o.Checksum {
	case "", "no-checksum":
	case "sha256":
		a.Checksum = 1
	case "xx-hash3":
		a.Checksum = 2
	default:
		return nil, fmt.Errorf("unsupported checksum %q", o.Checksum)
	}
	vfs, files, err := a.standaloneVFS(sections[3], sections[4])
	if err != nil {
		return nil, err
	}
	entryURL, err := url.Parse(metadata.Entry)
	if err != nil || entryURL.IsAbs() || strings.HasPrefix(entryURL.Path, "../") {
		return nil, fmt.Errorf("unsupported standalone entrypoint")
	}
	suffix := "/" + entryURL.Path
	if !strings.HasSuffix(filepath.ToSlash(entry), suffix) {
		return nil, fmt.Errorf("standalone entrypoint does not match input")
	}
	base := strings.TrimSuffix(filepath.ToSlash(entry), suffix) + "/"
	key := func(specifier string) (string, error) {
		u, err := url.Parse(specifier)
		if err != nil {
			return "", err
		}
		if u.Scheme != "file" {
			return specifier, nil
		}
		if !strings.HasPrefix(u.Path, base) {
			return "", fmt.Errorf("standalone graph file outside workspace")
		}
		return (&url.URL{Path: strings.TrimPrefix(u.Path, base), RawQuery: u.RawQuery, Fragment: u.Fragment}).String(), nil
	}
	for _, m := range graph.Modules {
		if m.Error != "" {
			return nil, fmt.Errorf("module %s: %s", m.Specifier, m.Error)
		}
		if !strings.HasPrefix(m.Specifier, "file:") || m.Kind == "external" {
			continue
		}
		name, err := key(m.Specifier)
		if err != nil {
			return nil, err
		}
		u, err := url.Parse(name)
		if err != nil {
			return nil, err
		}
		source, ok := files[path.Join(vfs.Root, u.Path)]
		if !ok {
			return nil, fmt.Errorf("module absent from standalone VFS: %s", name)
		}
		kind := byte(0)
		if m.MediaType == "Json" {
			kind = 1
		}
		if m.MediaType == "Wasm" {
			kind = 4
		}
		a.Modules = append(a.Modules, Module{Specifier: name, Kind: kind, Source: source})
	}
	if err = a.standaloneRemote(sections[2]); err != nil {
		return nil, err
	}
	assets, err := a.bundleStatic(o.StaticPatterns)
	if err != nil {
		return nil, err
	}
	for i, asset := range assets {
		name, err := key("file://" + strings.TrimPrefix(asset, "static:"))
		if err != nil {
			return nil, err
		}
		replacement := "static:" + name
		for j := range a.Modules {
			if a.Modules[j].Specifier == asset {
				a.Modules[j].Specifier = replacement
				break
			}
		}
		assets[i] = replacement
	}
	meta, err := metadataWithResolver(metadata.Entry, vfs, assets, metadata.Workspace, metadata.NodeModules)
	if err != nil {
		return nil, err
	}
	a.Modules = append(a.Modules, Module{Specifier: VersionKey, Kind: 3, Source: []byte("2.0")}, Module{Specifier: MetadataKey, Kind: 3, Source: meta})
	if _, err = a.VirtualFileSystem(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Archive) standaloneRemote(data []byte) error {
	c := &standaloneCursor{cursor: cursor{data: data}}
	modules, redirects := c.little32(), c.little32()
	if uint64(modules) > uint64(len(data))/12 || uint64(redirects) > uint64(len(data))/8 {
		return fmt.Errorf("invalid standalone remote counts")
	}
	type entry struct {
		name   string
		offset uint64
	}
	entries := make([]entry, 0, int(modules))
	seen := map[string]bool{}
	for i := uint32(0); i < modules; i++ {
		name := c.string32()
		if seen[name] {
			return fmt.Errorf("duplicate standalone module")
		}
		seen[name] = true
		entries = append(entries, entry{name, c.little64()})
	}
	for i := uint32(0); i < redirects; i++ {
		name, target := c.string32(), c.string32()
		if seen[name] {
			return fmt.Errorf("duplicate standalone redirect")
		}
		seen[name] = true
		a.Modules = append(a.Modules, Module{Specifier: name, Redirect: target})
	}
	if c.err != nil {
		return c.err
	}
	payload := c.data[c.pos:]
	for _, e := range entries {
		if e.offset > uint64(len(payload)) {
			return fmt.Errorf("standalone remote offset out of bounds")
		}
		r := &standaloneCursor{cursor: cursor{data: payload[e.offset:]}}
		media := r.u8()
		source := r.bytes64()
		if r.err != nil {
			return r.err
		}
		kind := byte(0)
		switch media {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10:
		case 11:
			kind = 1
		case 12:
			kind = 4
		default:
			return fmt.Errorf("unsupported standalone remote media type %d", media)
		}
		a.Modules = append(a.Modules, Module{Specifier: e.name, Kind: kind, Source: source})
	}
	return nil
}
