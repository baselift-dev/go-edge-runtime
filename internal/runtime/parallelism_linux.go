package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// AvailableParallelism accounts for affinity and visible cgroup CPU quotas.
// Go 1.24 NumCPU handles affinity but does not itself account for quota.
func AvailableParallelism() int {
	groups, _ := os.ReadFile("/proc/self/cgroup")
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	return quotaParallelism(runtime.NumCPU(), controllerCgroups(string(groups), string(mounts), "cpu"), os.ReadFile)
}

func quotaParallelism(cpus int, groups []cgroupLocation, read func(string) ([]byte, error)) int {
	if cpus < 1 {
		cpus = 1
	}
	for _, group := range groups {
		for directory := group.directory; ; directory = filepath.Dir(directory) {
			var quota, period string
			if group.unified {
				data, _ := read(filepath.Join(directory, "cpu.max"))
				fields := strings.Fields(string(data))
				if len(fields) == 2 {
					quota, period = fields[0], fields[1]
				}
			} else {
				q, _ := read(filepath.Join(directory, "cpu.cfs_quota_us"))
				p, _ := read(filepath.Join(directory, "cpu.cfs_period_us"))
				quota, period = strings.TrimSpace(string(q)), strings.TrimSpace(string(p))
			}
			q, qerr := strconv.ParseUint(quota, 10, 64)
			p, perr := strconv.ParseUint(period, 10, 64)
			if qerr == nil && perr == nil && q > 0 && p > 0 {
				limit := q / p
				// Rust available_parallelism floors core-equivalent quotas,
				// then clamps to one, including a fractional CPU allocation.
				if limit < 1 {
					limit = 1
				}
				if limit < uint64(cpus) {
					cpus = int(limit)
				}
			}
			if directory == group.mount || directory == filepath.Dir(directory) {
				break
			}
		}
	}
	return cpus
}
