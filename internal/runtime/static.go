package runtime

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Static assets are snapshotted before module startup, like native ESZIP assets.
// Glob patterns are relative to the host runtime's cwd, not the service root.
func staticAssets(patterns []string, dir string) (map[string]string, error) {
	result := map[string]string{}
	for _, pattern := range patterns {
		abs, err := filepath.Abs(pattern)
		if err != nil {
			return nil, err
		}
		parts := strings.Split(filepath.ToSlash(abs), "/")
		for _, part := range parts {
			if part != "**" {
				if _, err = filepath.Match(part, ""); err != nil {
					return nil, err
				}
			}
		}
		matches := []string{}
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
			err = filepath.WalkDir(base, func(path string, d fs.DirEntry, e error) error {
				if os.IsNotExist(e) {
					return nil
				}
				if e != nil {
					return e
				}
				if !d.IsDir() && globParts(parts, strings.Split(filepath.ToSlash(path), "/")) {
					matches = append(matches, path)
				}
				return nil
			})
		}
		if err != nil {
			return nil, fmt.Errorf("static pattern %q: %w", pattern, err)
		}
		for _, path := range matches {
			if _, ok := result[path]; ok {
				continue
			}
			info, e := os.Stat(path)
			if e != nil {
				return nil, e
			}
			if info.IsDir() {
				continue
			}
			content, e := os.ReadFile(path)
			if e != nil {
				return nil, e
			}
			dst := filepath.Join(dir, "static", strconv.Itoa(len(result)))
			if e = os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
				return nil, e
			}
			if e = os.WriteFile(dst, content, 0400); e != nil {
				return nil, e
			}
			result[path] = dst
		}
	}
	return result, nil
}

func globParts(pattern, path []string) bool {
	if len(pattern) == 0 {
		return len(path) == 0
	}
	if pattern[0] == "**" {
		return globParts(pattern[1:], path) || (len(path) > 0 && globParts(pattern, path[1:]))
	}
	if len(path) == 0 {
		return false
	}
	match, _ := filepath.Match(pattern[0], path[0])
	return match && globParts(pattern[1:], path[1:])
}
