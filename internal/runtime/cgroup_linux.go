package runtime

import (
	"path/filepath"
	"strings"
)

type cgroupLocation struct {
	directory, mount string
	unified          bool
}

func controllerCgroups(groups, mounts, controllerName string) []cgroupLocation {
	var v1, v2 string
	for _, line := range strings.Split(groups, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		if fields[1] == "" {
			v2 = fields[2]
		}
		for _, controller := range strings.Split(fields[1], ",") {
			if controller == controllerName {
				v1 = fields[2]
			}
		}
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var result []cgroupLocation
	for _, line := range strings.Split(mounts, "\n") {
		before, after, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		left, right := strings.Fields(before), strings.Fields(after)
		if len(left) < 5 || len(right) < 3 {
			continue
		}
		path, unified := "", false
		if right[0] == "cgroup2" {
			path, unified = v2, true
		}
		if right[0] == "cgroup" {
			for _, controller := range strings.Split(right[2], ",") {
				if controller == controllerName {
					path = v1
				}
			}
		}
		if path == "" || !filepath.IsAbs(path) {
			continue
		}
		root, mount := filepath.Clean(unescape.Replace(left[3])), filepath.Clean(unescape.Replace(left[4]))
		rel, err := filepath.Rel(root, filepath.Clean(path))
		if path == "/" {
			rel, err = ".", nil
		}
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		result = append(result, cgroupLocation{filepath.Join(mount, rel), mount, unified})
	}
	return result
}
