//go:build linux

package runtime

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	inspectorWorkerUID = 65532
	inspectorWorkerGID = 65532
)

// newInspectorControlSocketpair returns a one-way, close-on-exec Unix socket
// pair. Unlike a pipe, a socket descriptor cannot be reopened through
// /proc/<pid>/fd/N. SOCK_SEQPACKET is preferred so each engine write remains a
// record; SOCK_STREAM is retained only for Linux kernels that do not implement
// Unix seqpacket sockets.
func newInspectorControlSocketpair() (*os.File, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ESOCKTNOSUPPORT) || errors.Is(err, unix.EINVAL) {
		fds, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("create inspector control socketpair: %w", err)
	}
	closeBoth := func() {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	}
	// The host endpoint only reads and the engine endpoint only writes. This
	// also makes accidental use of the opposite direction fail immediately.
	if err = unix.Shutdown(fds[0], unix.SHUT_WR); err != nil {
		closeBoth()
		return nil, nil, fmt.Errorf("restrict inspector host socket: %w", err)
	}
	if err = unix.Shutdown(fds[1], unix.SHUT_RD); err != nil {
		closeBoth()
		return nil, nil, fmt.Errorf("restrict inspector engine socket: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "go-edge-inspector-control-host"), os.NewFile(uintptr(fds[1]), "go-edge-inspector-control-engine"), nil
}

// verifyInspectorWorkerIdentity runs after the authenticated engine transcript
// and before bootstrap stdin is released. The patched engine has already
// dropped from root to this fixed owner-policy identity at that point.
func verifyInspectorWorkerIdentity(pid int) error {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return fmt.Errorf("read inspector worker identity: %w", err)
	}
	fields := make(map[string][]string)
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok {
			fields[name] = strings.Fields(value)
		}
	}
	wantIDs := func(name string, value uint32) error {
		values := fields[name]
		if len(values) != 4 {
			return fmt.Errorf("inspector worker %s is missing", strings.ToLower(name))
		}
		want := strconv.FormatUint(uint64(value), 10)
		for _, actual := range values {
			if actual != want {
				return fmt.Errorf("inspector worker %s did not drop privileges", strings.ToLower(name))
			}
		}
		return nil
	}
	if err := wantIDs("Uid", inspectorWorkerUID); err != nil {
		return err
	}
	if err := wantIDs("Gid", inspectorWorkerGID); err != nil {
		return err
	}
	if groups := fields["Groups"]; len(groups) != 0 {
		return errors.New("inspector worker retained supplementary groups")
	}
	for _, name := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		values := fields[name]
		if len(values) != 1 {
			return fmt.Errorf("inspector worker %s is missing", name)
		}
		value, err := strconv.ParseUint(values[0], 16, 64)
		if err != nil || value != 0 {
			return fmt.Errorf("inspector worker retained %s", name)
		}
	}
	if values := fields["NoNewPrivs"]; len(values) != 1 || values[0] != "1" {
		return errors.New("inspector worker did not enable no_new_privs")
	}
	return nil
}
