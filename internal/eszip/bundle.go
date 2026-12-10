package eszip

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type BundleOptions struct {
	Entrypoint, Deno, ImportMap, Checksum string
	Reload                                bool
	StaticPatterns                        []string
	LocalOnly                             bool
}
type moduleGraph struct {
	Modules []struct {
		Specifier, Local, MediaType, Kind, Error, NPMPackage string
		Dependencies                                         []struct{ Specifier, NPMPackage string }
	}
	Roots       []string
	Redirects   map[string]string
	NPMPackages map[string]struct {
		Name, Version, RegistryURL string
		Dependencies               []string
	}
	// NPMOrder is the order in which Deno serialized the managed npm
	// snapshot. It is not part of the public info schema, but object member
	// order is preserved by Deno and determines the copy index assigned to
	// peer-resolution contexts. Keeping it lets the Go packager select the
	// same node_modules/.deno/<package>[_copy] directory as native Deno.
	NPMOrder []string `json:"-"`
}

// UnmarshalJSON keeps the npmPackages object order in addition to decoding
// the normal graph map. Go maps intentionally do not preserve JSON order,
// while Deno's managed resolver uses snapshot order when assigning copy
// indexes to packages that share a name and version but have different peer
// contexts.
func (g *moduleGraph) UnmarshalJSON(data []byte) error {
	type plain moduleGraph
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*g = moduleGraph(decoded)
	var raw struct {
		NPMPackages json.RawMessage `json:"npmPackages"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw.NPMPackages) == 0 || bytes.Equal(raw.NPMPackages, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw.NPMPackages))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("npmPackages is not an object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok {
			return fmt.Errorf("npmPackages has a non-string key")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		g.NPMOrder = append(g.NPMOrder, name)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	return nil
}

// Bundle uses the independent Deno engine's resolver and compile-only cache.
// ESZIP framing, integrity, paths and packaging are implemented in Go.
func Bundle(ctx context.Context, o BundleOptions) (*Archive, error) {
	entry, err := filepath.Abs(o.Entrypoint)
	if err != nil {
		return nil, err
	}
	if o.ImportMap != "" {
		o.ImportMap, err = filepath.Abs(o.ImportMap)
		if err != nil {
			return nil, err
		}
	}
	deno, err := exec.LookPath(o.Deno)
	if err != nil {
		return nil, err
	}
	deno, err = filepath.Abs(deno)
	if err != nil {
		return nil, err
	}
	cache, err := os.MkdirTemp("", "go-edge-bundle-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(cache)
	environment := bundleEnvironment(cache)
	args := []string{"--no-lock"}
	if o.LocalOnly {
		args = append(args, "--no-remote", "--no-npm")
	} else {
		args = append(args, "--allow-import")
	}
	if o.ImportMap != "" {
		args = append(args, "--import-map="+o.ImportMap)
	}
	if o.Reload {
		args = append(args, "--reload")
	}
	args = append(args, entry)
	cmd := exec.CommandContext(ctx, deno, append([]string{"info", "--json"}, args...)...)
	cmd.Dir = filepath.Dir(entry)
	cmd.Env = environment
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("resolve module graph: %w", err)
	}
	var graph moduleGraph
	if err = json.Unmarshal(data, &graph); err != nil {
		return nil, err
	}
	for _, module := range graph.Modules {
		if module.Kind == "external" && strings.HasPrefix(module.Specifier, "file:") {
			return bundleStandalone(ctx, o, graph, entry, deno, cache, environment, args)
		}
	}
	// Populate only compiler output, without executing function modules or npm
	// lifecycle scripts. A private cache prevents mixing emits from other builds.
	compile := exec.CommandContext(ctx, deno, append([]string{"cache", "--no-check"}, args...)...)
	compile.Dir, compile.Env, compile.Stderr = cmd.Dir, environment, os.Stderr
	if err = compile.Run(); err != nil {
		return nil, fmt.Errorf("compile module graph: %w", err)
	}
	emitted, err := readEmittedModules(filepath.Join(cache, "gen"))
	if err != nil {
		return nil, err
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
	vfs, err := a.bundleNPM(graph, cache, filepath.Dir(entry))
	if err != nil {
		return nil, err
	}
	for _, m := range graph.Modules {
		if m.Error != "" {
			return nil, fmt.Errorf("module %s: %s", m.Specifier, m.Error)
		}
		if m.Kind == "node" || m.Kind == "npm" {
			continue
		}
		if m.Local == "" {
			return nil, fmt.Errorf("bundling module kind %q (%s) is not implemented", m.Kind, m.Specifier)
		}
		source, err := os.ReadFile(m.Local)
		if err != nil {
			return nil, err
		}
		mod := Module{Specifier: m.Specifier}
		switch m.MediaType {
		case "Json":
			mod.Kind = 1
			mod.Source = source
		case "Wasm":
			mod.Kind = 4
			mod.Source = source
		default:
			if output, ok := emitted[m.Specifier]; ok {
				mod.Source, mod.SourceMap = output.Source, output.SourceMap
			} else {
				switch m.MediaType {
				case "TypeScript", "Mts", "Cts", "Tsx", "Jsx":
					return nil, fmt.Errorf("missing Deno compiler output for %s", m.Specifier)
				}
				mod.Source = source
			}
		}
		a.Modules = append(a.Modules, mod)
	}
	for from, to := range graph.Redirects {
		a.Modules = append(a.Modules, Module{Specifier: from, Redirect: to})
	}
	// Native v2 metadata identifies the root without a command-line override.
	entryKey := (&url.URL{Scheme: "file", Path: entry}).String()
	assets, err := a.bundleStatic(o.StaticPatterns)
	if err != nil {
		return nil, err
	}
	meta, err := metadataWithAssets(entryKey, vfs, assets)
	if err != nil {
		return nil, err
	}
	a.Modules = append(a.Modules, Module{Specifier: VersionKey, Kind: 3, Source: []byte("2.0")}, Module{Specifier: MetadataKey, Kind: 3, Source: meta})
	if len(graph.Roots) > 0 {
		root := graph.Roots[0]
		for i := range a.Modules {
			if a.Modules[i].Specifier == root {
				a.Modules[0], a.Modules[i] = a.Modules[i], a.Modules[0]
				break
			}
		}
	}
	// Offline extraction maps bare specifiers using the original import map.
	if o.ImportMap != "" {
		raw, e := os.ReadFile(o.ImportMap)
		if e != nil {
			return nil, e
		}
		path, _ := filepath.Abs(o.ImportMap)
		a.Modules = append(a.Modules, Module{Specifier: (&url.URL{Scheme: "file", Path: path}).String(), Kind: 2, Source: raw})
	}
	return a, nil
}
