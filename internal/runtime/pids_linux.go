//go:build linux

package runtime

import (
	"path/filepath"
	"strconv"
	"strings"
)

// containerPIDsReader returns the most constrained visible pids cgroup. It is
// intentionally a small, read-only probe used before force-created workers are
// admitted; an unavailable/unlimited controller disables pressure cleanup.
func containerPIDsReader(read func(string) ([]byte, error)) func() (uint64, uint64, bool) {
	groups, _ := read("/proc/self/cgroup")
	mounts, _ := read("/proc/self/mountinfo")
	locations := controllerCgroups(string(groups), string(mounts), "pids")
	return func() (uint64, uint64, bool) {
		var current, limit uint64
		for _, group := range locations {
			for directory := group.directory; ; directory = filepath.Dir(directory) {
				cur, curErr := readPIDValue(read, filepath.Join(directory, "pids.current"))
				maxRaw, maxErr := read(filepath.Join(directory, "pids.max"))
				maxText := strings.TrimSpace(string(maxRaw))
				max, parseErr := strconv.ParseUint(maxText, 10, 64)
				if curErr == nil && maxErr == nil && parseErr == nil && max > 0 && max < 1<<62 {
					if limit == 0 || float64(cur)/float64(max) > float64(current)/float64(limit) {
						current, limit = cur, max
					}
				}
				if directory == group.mount || directory == filepath.Dir(directory) {
					break
				}
			}
		}
		return current, limit, limit != 0
	}
}

func readPIDValue(read func(string) ([]byte, error), path string) (uint64, error) {
	data, err := read(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

func pidsPressure(current, limit uint64) bool {
	return limit > 0 && current >= (limit*80+99)/100
}
