package runtime

import (
	"errors"
	"testing"
)

func TestContainerPIDsReaderUsesMostConstrainedCgroup(t *testing.T) {
	files := map[string][]byte{
		"/proc/self/cgroup":                       []byte("0::/docker/test\n"),
		"/proc/self/mountinfo":                    []byte("1 2 0:3 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"),
		"/sys/fs/cgroup/docker/test/pids.current": []byte("205\n"),
		"/sys/fs/cgroup/docker/test/pids.max":     []byte("256\n"),
	}
	read := func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, errors.New("missing")
		}
		return data, nil
	}
	current, limit, ok := containerPIDsReader(read)()
	if !ok || current != 205 || limit != 256 {
		t.Fatalf("pids = (%d, %d, %v)", current, limit, ok)
	}
	if !pidsPressure(current, limit) {
		t.Fatal("80 percent cgroup pressure was not detected")
	}
	if pidsPressure(204, limit) {
		t.Fatal("sub-threshold cgroup pressure was detected")
	}
}
