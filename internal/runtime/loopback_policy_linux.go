//go:build linux

package runtime

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Worker processes use a stable, unprivileged identity so the kernel can
// apply an owner rule without changing the host's default OUTPUT policy.
// The image reserves this UID; a numeric credential also works in a minimal
// image where /etc/passwd is unavailable.
const (
	edgeWorkerUID uint32 = 65532
	edgeWorkerGID uint32 = 65532
)

type loopbackPolicy struct {
	mode      string
	chain     string
	installed []string
}

func validateLoopbackPolicy(value string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "disabled", "best-effort", "required":
		return nil
	default:
		return fmt.Errorf("loopback-policy must be disabled, best-effort or required (got %q)", value)
	}
}

func newLoopbackPolicy(mode, controlURL, token string, ports ...string) (*loopbackPolicy, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" || mode == "disabled" {
		return nil, nil
	}
	if err := validateLoopbackPolicy(mode); err != nil {
		return nil, err
	}
	if os.Geteuid() != 0 {
		return policyFailure(mode, errors.New("loopback-policy requires root to install owner firewall rules"))
	}
	parsed, err := policyPorts(controlURL, ports...)
	if err != nil {
		return policyFailure(mode, err)
	}
	chain := policyChain(token)
	p := &loopbackPolicy{mode: mode, chain: chain}
	for _, family := range []string{"iptables", "ip6tables"} {
		if err := installPolicyFamily(family, chain, parsed, resolverAddresses(family == "ip6tables")); err != nil {
			p.cleanup()
			return policyFailure(mode, fmt.Errorf("%s: %w", family, err))
		}
		p.installed = append(p.installed, family)
	}
	return p, nil
}

func policyFailure(mode string, err error) (*loopbackPolicy, error) {
	if mode == "best-effort" {
		slog.Warn("loopback owner policy unavailable; retaining application guard", "error", err)
		return nil, nil
	}
	return nil, err
}

func policyChain(token string) string {
	token = strings.ToUpper(token)
	if len(token) > 18 {
		token = token[:18]
	}
	return "GOE_" + token
}

func policyPorts(controlURL string, values ...string) ([]uint16, error) {
	result := map[uint16]bool{}
	if controlURL != "" {
		u, err := url.Parse(controlURL)
		if err != nil {
			return nil, fmt.Errorf("invalid control URL: %w", err)
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("control URL has no usable port: %q", controlURL)
		}
		result[uint16(port)] = true
	}
	for _, raw := range values {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		port, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("loopback policy requires fixed public ports; got %q", raw)
		}
		result[uint16(port)] = true
	}
	ports := make([]uint16, 0, len(result))
	for port := range result {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports, nil
}

func resolverAddresses(ipv6 bool) []string {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer file.Close()
	seen := map[string]bool{}
	var result []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(fields[1])
		if ip == nil || (ip.To4() != nil) == ipv6 || !ip.IsLoopback() {
			continue
		}
		canonical := ip.String()
		if !seen[canonical] {
			seen[canonical] = true
			result = append(result, canonical)
		}
	}
	return result
}

func installPolicyFamily(binary, chain string, ports []uint16, resolvers []string) error {
	if err := runFirewall(binary, "-N", chain); err != nil {
		return err
	}
	rollback := true
	defer func() {
		if rollback {
			_ = runFirewall(binary, "-D", "OUTPUT", "-m", "owner", "--uid-owner", strconv.FormatUint(uint64(edgeWorkerUID), 10), "-j", chain)
			_ = runFirewall(binary, "-F", chain)
			_ = runFirewall(binary, "-X", chain)
		}
	}()
	uid := strconv.FormatUint(uint64(edgeWorkerUID), 10)
	if err := runFirewall(binary, "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", uid, "-j", chain); err != nil {
		return err
	}
	if err := runFirewall(binary, "-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		return err
	}
	for _, resolver := range resolvers {
		for _, protocol := range []string{"udp", "tcp"} {
			if err := runFirewall(binary, "-A", chain, "-d", resolver, "-p", protocol, "-m", protocol, "--dport", "53", "-j", "ACCEPT"); err != nil {
				return err
			}
		}
	}
	for _, port := range ports {
		if err := runFirewall(binary, "-A", chain, "-d", loopbackNetwork(binary), "-p", "tcp", "-m", "tcp", "--dport", strconv.Itoa(int(port)), "-j", "ACCEPT"); err != nil {
			return err
		}
	}
	if binary == "iptables" {
		if err := runFirewall(binary, "-A", chain, "-d", "127.0.0.0/8", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
			return err
		}
	} else if err := runFirewall(binary, "-A", chain, "-d", "::1/128", "-j", "REJECT"); err != nil {
		return err
	} else if err := runFirewall(binary, "-A", chain, "-d", "::ffff:127.0.0.0/104", "-j", "REJECT"); err != nil {
		return err
	}
	if err := runFirewall(binary, "-A", chain, "-j", "RETURN"); err != nil {
		return err
	}
	rollback = false
	return nil
}

func loopbackNetwork(binary string) string {
	if binary == "ip6tables" {
		return "::1/128"
	}
	return "127.0.0.0/8"
}

func runFirewall(binary string, args ...string) error {
	cmd := exec.Command(binary, args...)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(output.String())
		if message == "" {
			return fmt.Errorf("%s: %w", strings.Join(append([]string{binary}, args...), " "), err)
		}
		return fmt.Errorf("%s: %w: %s", strings.Join(append([]string{binary}, args...), " "), err, message)
	}
	return nil
}

func (p *loopbackPolicy) cleanup() {
	if p == nil {
		return
	}
	uid := strconv.FormatUint(uint64(edgeWorkerUID), 10)
	for _, binary := range p.installed {
		_ = runFirewall(binary, "-D", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-j", p.chain)
		_ = runFirewall(binary, "-F", p.chain)
		_ = runFirewall(binary, "-X", p.chain)
	}
	p.installed = nil
}

func (p *loopbackPolicy) prepareWorker(stateDir, dir, tmp string, cmd *exec.Cmd, inspector bool) (bool, error) {
	if p == nil {
		return false, nil
	}
	if os.Geteuid() != 0 {
		return false, errors.New("loopback policy worker isolation requires root")
	}
	if err := os.Chmod(stateDir, 0711); err != nil {
		return false, err
	}
	for _, root := range []string{dir, tmp} {
		if err := chownTree(root); err != nil {
			return false, err
		}
	}
	if inspector {
		dumpablePolicy, err := os.ReadFile("/proc/sys/fs/suid_dumpable")
		if err != nil {
			return false, fmt.Errorf("read inspector dumpability policy: %w", err)
		}
		if strings.TrimSpace(string(dumpablePolicy)) != "0" {
			return false, errors.New("inspector privilege transition requires fs.suid_dumpable=0")
		}
		// Exec as root so no untrusted same-UID process can inspect the control
		// descriptor during exec. The digest-pinned v5 engine disables dumpability
		// at its first instruction, removes these variables, drops every UID/GID
		// and supplementary group, disables dumpability again, and only then emits
		// the private transcript.
		cmd.Env = append(cmd.Env,
			"GO_EDGE_ENGINE_DROP_UID="+strconv.FormatUint(uint64(edgeWorkerUID), 10),
			"GO_EDGE_ENGINE_DROP_GID="+strconv.FormatUint(uint64(edgeWorkerGID), 10),
		)
		return true, nil
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: edgeWorkerUID, Gid: edgeWorkerGID, Groups: []uint32{}}
	return false, nil
}

func chownTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if err := os.Chown(path, int(edgeWorkerUID), int(edgeWorkerGID)); err != nil {
			return err
		}
		return nil
	})
}
