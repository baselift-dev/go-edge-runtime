package eszip

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// StaticAsset names a declared opaque resource; Path is confined to an
// extraction root and uses the same mapping as the source module's file URL.
type StaticAsset struct {
	Specifier, Path string
	Source          []byte
}

func (a *Archive) StaticAssets() ([]StaticAsset, error) {
	var data []byte
	modules := make(map[string]Module, len(a.Modules))
	for _, m := range a.Modules {
		modules[m.Specifier] = m
		if m.Specifier == MetadataKey {
			data = m.Source
		}
	}
	if len(data) < 120 {
		return nil, nil
	}
	r := archivedReader{data: data}
	position, count, err := r.vector(len(data)-120+44, 8)
	if err != nil {
		return nil, fmt.Errorf("static asset metadata: %w", err)
	}
	assets := make([]StaticAsset, 0, count)
	seen := map[string]string{}
	for i := 0; i < count; i++ {
		key, err := r.text(position + i*8)
		if err != nil {
			return nil, fmt.Errorf("static asset specifier: %w", err)
		}
		if !strings.HasPrefix(key, "static:") {
			return nil, fmt.Errorf("invalid static asset specifier %q", key)
		}
		name := strings.TrimPrefix(key, "static:")
		if strings.HasPrefix(name, "/") {
			name = "file://" + name
		}
		u, err := url.Parse(name)
		if err != nil || (u.Scheme != "" && u.Scheme != "file") || (u.Host != "" && u.Host != "localhost") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("unsupported static asset path %q", name)
		}
		path, err := safePath(name)
		if err != nil {
			return nil, fmt.Errorf("static asset path: %w", err)
		}
		if previous := seen[path]; previous != "" {
			if previous == key {
				continue
			} // overlapping native --static globs
			return nil, fmt.Errorf("static asset path collision %q", path)
		}
		seen[path] = key
		m, ok := modules[key]
		if !ok || m.Kind != 3 || m.Redirect != "" {
			return nil, fmt.Errorf("static asset %q has no opaque module", key)
		}
		assets = append(assets, StaticAsset{Specifier: key, Path: path, Source: m.Source})
	}
	return assets, nil
}

// ExtractStaticAssets writes to a separate NEW directory so a resource with
// the same filename as code cannot replace that code or generated import maps.
// The returned lookup keys refer to the extracted module's virtual filenames.
func (a *Archive) ExtractStaticAssets(destination, moduleRoot string) (map[string]string, error) {
	assets, err := a.StaticAssets()
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(moduleRoot)
	if err != nil {
		return nil, err
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return nil, err
	}
	lookup := make(map[string]string, len(assets))
	for i, asset := range assets {
		physical := filepath.Join(destination, strconv.Itoa(i))
		file, err := os.OpenFile(physical, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
		if err != nil {
			return nil, err
		}
		_, err = file.Write(asset.Source)
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		lookup[filepath.Join(root, asset.Path)] = physical
	}
	return lookup, nil
}
