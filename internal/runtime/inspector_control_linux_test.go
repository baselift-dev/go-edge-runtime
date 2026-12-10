//go:build linux

package runtime

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const inspectorControlHelperRole = "GO_EDGE_TEST_INSPECTOR_CONTROL_ROLE"

func TestInspectorControlSocketCannotBeReopened(t *testing.T) {
	switch os.Getenv(inspectorControlHelperRole) {
	case "victim-credential", "victim-self-drop":
		inspectorControlVictim(t)
		return
	case "attacker":
		inspectorControlAttacker(t)
		return
	}

	host, engine, err := newInspectorControlSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	defer engine.Close()
	for _, endpoint := range []*os.File{host, engine} {
		kind, err := unix.GetsockoptInt(int(endpoint.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_SEQPACKET && kind != unix.SOCK_STREAM {
			t.Fatalf("control endpoint is not a Unix stream socket: type=%d err=%v", kind, err)
		}
		flags, err := unix.FcntlInt(endpoint.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("control endpoint is not close-on-exec: flags=%d err=%v", flags, err)
		}
		if reopened, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(endpoint.Fd()), 10)); err == nil {
			reopened.Close()
			t.Fatal("Unix socket endpoint reopened through /proc/self/fd")
		}
	}
	if os.Geteuid() != 0 {
		// The production root-to-worker transition needs root. The socket reopen
		// assertion above still proves the transport property for unprivileged CI.
		return
	}
	host.Close()
	engine.Close()

	helper := copyInspectorControlHelper(t)
	// Cover both the old exec-with-Credential shape and the v5 production shape
	// where the digest-pinned engine disables dumpability before self-demotion.
	for _, role := range []string{"victim-credential", "victim-self-drop"} {
		runInspectorControlAttack(t, helper, role)
	}
}

func inspectorControlVictim(t *testing.T) {
	if os.Getenv(inspectorControlHelperRole) == "victim-self-drop" {
		if os.Geteuid() != 0 {
			t.Fatalf("self-drop victim did not start as root: %d", os.Geteuid())
		}
		policy, err := os.ReadFile("/proc/sys/fs/suid_dumpable")
		if err != nil || strings.TrimSpace(string(policy)) != "0" {
			t.Fatalf("unsafe fs.suid_dumpable policy: %q %v", policy, err)
		}
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setgroups(nil); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setresgid(inspectorWorkerGID, inspectorWorkerGID, inspectorWorkerGID); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setresuid(inspectorWorkerUID, inspectorWorkerUID, inspectorWorkerUID); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	// exec and UID changes can independently reset dumpability. The engine does
	// this after either transition and verifies the final state before attesting.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || dumpable != 0 {
		t.Fatalf("victim remains dumpable: %d %v", dumpable, err)
	}
	noNewPrivs, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || noNewPrivs != 1 {
		t.Fatalf("victim no_new_privs: %d %v", noNewPrivs, err)
	}
	if got := os.Geteuid(); got != inspectorWorkerUID {
		t.Fatalf("victim UID: %d", got)
	}
	if got := os.Getegid(); got != inspectorWorkerGID {
		t.Fatalf("victim GID: %d", got)
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) != 0 {
		t.Fatalf("victim groups: %v %v", groups, err)
	}
	if err := verifyInspectorWorkerIdentity(os.Getpid()); err != nil {
		t.Fatalf("victim terminal identity: %v", err)
	}
	if kind, err := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || kind != unix.SOCK_SEQPACKET && kind != unix.SOCK_STREAM {
		t.Fatalf("victim control descriptor: type=%d err=%v", kind, err)
	}
	ready := os.NewFile(4, "inspector-control-ready")
	if ready == nil {
		t.Fatal("missing readiness descriptor")
	}
	if _, err := fmt.Fprintf(ready, "READY dumpable=%d nnp=%d uid=%d gid=%d\n", dumpable, noNewPrivs, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatal(err)
	}
	ready.Close()
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func inspectorControlAttacker(t *testing.T) {
	pid, err := strconv.Atoi(os.Getenv("GO_EDGE_TEST_INSPECTOR_VICTIM_PID"))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid victim PID: %v", err)
	}
	fd, err := strconv.Atoi(os.Getenv("GO_EDGE_TEST_INSPECTOR_VICTIM_FD"))
	if err != nil || fd < 3 {
		t.Fatalf("invalid victim FD: %v", err)
	}
	if os.Geteuid() != inspectorWorkerUID || os.Getegid() != inspectorWorkerGID {
		t.Fatalf("attacker identity: %d:%d", os.Geteuid(), os.Getegid())
	}

	start := make(chan struct{})
	opened := make(chan error, 1)
	duplicated := make(chan error, 1)
	go func() {
		<-start
		file, err := os.Open(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		if err == nil {
			file.Close()
			err = fmt.Errorf("ordinary /proc open recreated the socket")
		}
		opened <- err
	}()
	go func() {
		<-start
		pidfd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			duplicated <- fmt.Errorf("pidfd_open: %w", err)
			return
		}
		defer unix.Close(pidfd)
		stolen, err := unix.PidfdGetfd(pidfd, fd, 0)
		if err == nil {
			unix.Close(stolen)
			err = fmt.Errorf("pidfd_getfd duplicated the protected socket")
		}
		duplicated <- err
	}()
	close(start)
	if err := <-opened; err == nil || strings.Contains(err.Error(), "recreated") {
		t.Fatalf("ordinary reopen result: %v", err)
	}
	if err := <-duplicated; err == nil || strings.Contains(err.Error(), "duplicated") || strings.Contains(err.Error(), "pidfd_open") {
		t.Fatalf("pidfd attack result: %v", err)
	}
	seccomp := "unknown"
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Seccomp:") {
				seccomp = strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:"))
				break
			}
		}
	}
	fmt.Printf("ATTACK_BLOCKED seccomp=%s\n", seccomp)
}

func copyInspectorControlHelper(t *testing.T) string {
	t.Helper()
	source, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("", "go-edge-inspector-control-helper-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	target := filepath.Join(directory, "runtime.test")
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(output, input); err != nil {
		output.Close()
		t.Fatal(err)
	}
	if err = output.Close(); err != nil {
		t.Fatal(err)
	}
	return target
}

func runInspectorControlAttack(t *testing.T, helper, role string) {
	t.Helper()
	host, engine, err := newInspectorControlSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		engine.Close()
		t.Fatal(err)
	}
	defer readyRead.Close()
	stdinRead, stdinWrite, err := os.Pipe()
	if err != nil {
		engine.Close()
		readyWrite.Close()
		t.Fatal(err)
	}
	defer stdinRead.Close()
	defer stdinWrite.Close()

	var victimOutput bytes.Buffer
	victim := exec.Command(helper, "-test.run=^TestInspectorControlSocketCannotBeReopened$")
	victim.Env = append(os.Environ(), inspectorControlHelperRole+"="+role)
	victim.ExtraFiles = []*os.File{engine, readyWrite}
	victim.Stdin = stdinRead
	victim.Stdout = &victimOutput
	victim.Stderr = &victimOutput
	if role == "victim-credential" {
		victim.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
			Uid: inspectorWorkerUID, Gid: inspectorWorkerGID, Groups: []uint32{},
		}}
	}
	if err := victim.Start(); err != nil {
		engine.Close()
		readyWrite.Close()
		t.Fatal(err)
	}
	engine.Close()
	readyWrite.Close()
	readyResult := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(readyRead)
		readyResult <- data
	}()
	select {
	case ready := <-readyResult:
		if !strings.Contains(string(ready), "READY dumpable=0 nnp=1 uid=65532 gid=65532") {
			stdinWrite.Close()
			_ = victim.Wait()
			t.Fatalf("%s victim did not prove terminal security state: %q %s", role, ready, victimOutput.String())
		}
		t.Logf("%s victim evidence: %s", role, strings.TrimSpace(string(ready)))
	case <-time.After(5 * time.Second):
		stdinWrite.Close()
		_ = victim.Process.Kill()
		_ = victim.Wait()
		t.Fatalf("%s victim readiness timed out: %s", role, victimOutput.String())
	}

	var attackerOutput bytes.Buffer
	attacker := exec.Command(helper, "-test.run=^TestInspectorControlSocketCannotBeReopened$")
	attacker.Env = append(os.Environ(),
		inspectorControlHelperRole+"=attacker",
		"GO_EDGE_TEST_INSPECTOR_VICTIM_PID="+strconv.Itoa(victim.Process.Pid),
		"GO_EDGE_TEST_INSPECTOR_VICTIM_FD=3",
	)
	attacker.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: inspectorWorkerUID, Gid: inspectorWorkerGID, Groups: []uint32{},
	}}
	attacker.Stdout = &attackerOutput
	attacker.Stderr = &attackerOutput
	if err := attacker.Run(); err != nil || !strings.Contains(attackerOutput.String(), "ATTACK_BLOCKED") {
		stdinWrite.Close()
		_ = victim.Wait()
		t.Fatalf("%s attacker: %v %s", role, err, attackerOutput.String())
	}
	t.Logf("%s attacker evidence: %s", role, strings.TrimSpace(attackerOutput.String()))
	stdinWrite.Close()
	if err := victim.Wait(); err != nil {
		t.Fatalf("%s victim exit: %v %s", role, err, victimOutput.String())
	}
}
