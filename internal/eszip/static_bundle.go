package eszip

import (
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// bundleStatic uses host-cwd glob patterns, matching the runtime's --static
// contract. Contents remain opaque and cannot replace a compiled code module.
func (a *Archive) bundleStatic(patterns []string) ([]string, error) {
	paths := map[string]bool{}
	for _, pattern := range patterns {
		abs, err := filepath.Abs(pattern)
		if err != nil {
			return nil, err
		}
		parts := strings.Split(filepath.ToSlash(abs), "/")
		for _, part := range parts {
			if part != "**" {
				if _, err := filepath.Match(part, ""); err != nil {
					return nil, fmt.Errorf("static pattern %q: %w", pattern, err)
				}
			}
		}
		var matches []string
		if !strings.Contains(abs, "**") {
			matches, err = filepath.Glob(abs)
		} else {
			base := "/"
			for _, part := range parts[1:] {
				if strings.ContainsAny(part, "*?[") {
					break
				}
				base = filepath.Join(base, part)
			}
			err = filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					return err
				}
				if !entry.IsDir() && matchStaticParts(parts, strings.Split(filepath.ToSlash(path), "/")) {
					matches = append(matches, path)
				}
				return nil
			})
		}
		if err != nil {
			return nil, fmt.Errorf("static pattern %q: %w", pattern, err)
		}
		for _, path := range matches {
			paths[path] = true
		}
	}
	names := make([]string, 0, len(paths))
	for path := range paths {
		names = append(names, path)
	}
	sort.Strings(names)
	keys := make([]string, 0, len(names))
	remaining := int64(MaxSize)
	for _, m := range a.Modules {
		remaining -= int64(len(m.Source) + len(m.SourceMap))
	}
	for _, path := range names {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("static asset is not a regular file: %s", path)
		}
		if info.Size() > remaining {
			return nil, fmt.Errorf("static assets exceed ESZIP size limit")
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(io.LimitReader(file, remaining+1))
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		remaining -= int64(len(content))
		if remaining < 0 {
			return nil, fmt.Errorf("static assets exceed ESZIP size limit")
		}
		// Go archives keep absolute file URLs for code modules. An absolute
		// static path targets that same virtual filename in the native loader.
		key := "static:" + (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()
		keys = append(keys, key)
		a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3, Source: content})
	}
	return keys, nil
}

func matchStaticParts(pattern, path []string) bool {
	if len(pattern) == 0 {
		return len(path) == 0
	}
	if pattern[0] == "**" {
		return matchStaticParts(pattern[1:], path) || (len(path) > 0 && matchStaticParts(pattern, path[1:]))
	}
	if len(path) == 0 {
		return false
	}
	ok, _ := filepath.Match(pattern[0], path[0])
	return ok && matchStaticParts(pattern[1:], path[1:])
}
