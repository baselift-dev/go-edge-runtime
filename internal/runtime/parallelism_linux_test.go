package runtime

import (
	"os"
	"testing"
)

func TestCPUQuotaParallelism(t *testing.T) {
	for _, test := range []struct {
		name, groups, mounts string
		cpus, want           int
		files                map[string]string
	}{
		{"ancestor", "0::/a/b", "1 2 0:3 / /cg rw - cgroup2 cgroup rw", 8, 1, map[string]string{"/cg/a/b/cpu.max": "max 100000", "/cg/a/cpu.max": "150000 100000", "/cg/cpu.max": "600000 100000"}},
		{"affinity", "0::/", "1 2 0:3 /docker/abc /cg rw - cgroup2 cgroup rw", 1, 1, map[string]string{"/cg/cpu.max": "200000 100000"}},
		{"fraction", "0::/", "1 2 0:3 / /cg rw - cgroup2 cgroup rw", 8, 1, map[string]string{"/cg/cpu.max": "1000 100000"}},
		{"unlimited", "0::/", "1 2 0:3 / /cg rw - cgroup2 cgroup rw", 8, 8, map[string]string{"/cg/cpu.max": "max 100000"}},
		{"invalid", "0::/", "1 2 0:3 / /cg rw - cgroup2 cgroup rw", 8, 8, map[string]string{"/cg/cpu.max": "200000 0"}},
		{"v1", "2:cpu,cpuacct:/a", "1 2 0:3 / /cg rw - cgroup cgroup rw,cpu,cpuacct", 8, 2, map[string]string{"/cg/a/cpu.cfs_quota_us": "250000", "/cg/a/cpu.cfs_period_us": "100000", "/cg/cpu.cfs_quota_us": "-1", "/cg/cpu.cfs_period_us": "100000"}},
		{"missing", "", "", 0, 1, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			read := func(path string) ([]byte, error) {
				if data, ok := test.files[path]; ok {
					return []byte(data), nil
				}
				return nil, os.ErrNotExist
			}
			groups := controllerCgroups(test.groups, test.mounts, "cpu")
			if got := quotaParallelism(test.cpus, groups, read); got != test.want {
				t.Fatalf("got %d, want %d", got, test.want)
			}
		})
	}
}
