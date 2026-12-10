// release_python_launcher is the static, ambient-independent entrypoint for the
// formal release closure. Rebuild from the repository root into a unique
// same-directory staging path with:
//
//   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 /usr/bin/go build -trimpath \
//     -buildvcs=false -ldflags=-buildid= \
//     -o scripts/.release_python.sh.<nonce>.tmp \
//     scripts/release_python_launcher.go
//
// Validate that staging ELF, chmod it 0755, fsync it, atomically rename it over
// scripts/release_python.sh, and fsync scripts/. Never build directly to the
// live launcher path: go build may reject or truncate an existing executable.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	defaultDockerHost = "unix:///var/run/docker.sock"
	fixedPath         = "/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin"
	pythonPath        = "/usr/bin/python3"
	policy            = "go-edge-release-python-v1"
)

func fail(format string, values ...any) {
	_, _ = fmt.Fprintf(os.Stderr, "release launcher: "+format+"\n", values...)
	os.Exit(64)
}

func normalizedDockerHost(value string) bool {
	if !strings.HasPrefix(value, "unix:///") || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	raw := strings.TrimPrefix(value, "unix://")
	return filepath.IsAbs(raw) && raw != "/" && filepath.Clean(raw) == raw && !strings.HasSuffix(raw, "/")
}

func launcherIdentity() (string, string, error) {
	if len(os.Args) == 0 || os.Args[0] == "" {
		return "", "", errors.New("argv[0] is missing")
	}
	lexical, err := filepath.Abs(os.Args[0])
	if err != nil {
		return "", "", err
	}
	lexical = filepath.Clean(lexical)
	resolved, err := filepath.EvalSymlinks(lexical)
	if err != nil {
		return "", "", err
	}
	if resolved != lexical {
		return "", "", errors.New("launcher path is symlinked or displaced")
	}
	pathInfo, err := os.Lstat(lexical)
	if err != nil {
		return "", "", err
	}
	executableInfo, err := os.Stat("/proc/self/exe")
	if err != nil {
		return "", "", err
	}
	if !pathInfo.Mode().IsRegular() || pathInfo.Mode()&0111 == 0 || !os.SameFile(pathInfo, executableInfo) {
		return "", "", errors.New("launcher pathname does not name the executing regular file")
	}
	file, err := os.Open(lexical)
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(pathInfo, opened) {
		return "", "", errors.New("launcher changed before hashing")
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", "", err
	}
	after, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	pathAfter, err := os.Lstat(lexical)
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(opened, after) || !os.SameFile(after, pathAfter) || after.Size() != opened.Size() || after.ModTime() != opened.ModTime() {
		return "", "", errors.New("launcher changed while hashing")
	}
	return lexical, hex.EncodeToString(digest.Sum(nil)), nil
}

func accountName() (string, error) {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return "", err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return "", err
	}
	statValue, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || statValue.Uid != 0 || before.Mode().Perm()&0022 != 0 {
		return "", errors.New("/etc/passwd is not a trusted root-owned regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1024*1024+1))
	if err != nil {
		return "", err
	}
	if len(data) > 1024*1024 {
		return "", errors.New("/etc/passwd is unreasonably large")
	}
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return "", errors.New("/etc/passwd changed while read")
	}
	uid := os.Geteuid()
	matches := make([]string, 0, 1)
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		parsed, parseErr := strconv.Atoi(fields[2])
		if parseErr == nil && parsed == uid {
			name := fields[0]
			if name == "" || strings.ContainsAny(name, "=\x00\r\n") {
				return "", errors.New("account name is invalid")
			}
			matches = append(matches, name)
		}
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("expected one /etc/passwd account for euid %d, found %d", uid, len(matches))
	}
	return matches[0], nil
}

func main() {
	// No ambient variable is consulted by launcher code. The static binary
	// clears the inherited environment before it parses argv or reads files.
	os.Clearenv()
	_ = syscall.Umask(0022)

	arguments := append([]string(nil), os.Args[1:]...)
	dockerHost := defaultDockerHost
	dockerHostMode := "default"
	if len(arguments) > 0 && arguments[0] == "--docker-host" {
		if len(arguments) < 3 {
			fail("--docker-host needs a value and target")
		}
		dockerHost = arguments[1]
		dockerHostMode = "explicit"
		arguments = arguments[2:]
	} else if len(arguments) > 0 && strings.HasPrefix(arguments[0], "--docker-host=") {
		dockerHost = strings.TrimPrefix(arguments[0], "--docker-host=")
		dockerHostMode = "explicit"
		arguments = arguments[1:]
	}
	if len(arguments) == 0 {
		fail("Python target or arguments are required")
	}
	if !normalizedDockerHost(dockerHost) {
		fail("Docker host must be a normalized absolute Unix socket")
	}

	launcher, launcherSHA256, err := launcherIdentity()
	if err != nil {
		fail("cannot bind launcher identity: %v", err)
	}
	account, err := accountName()
	if err != nil {
		fail("cannot resolve current account: %v", err)
	}
	projectRoot := filepath.Dir(filepath.Dir(launcher))
	if err := os.Chdir(projectRoot); err != nil {
		fail("cannot enter project root: %v", err)
	}

	environment := []string{
		"PATH=" + fixedPath,
		"HOME=/usr/share/empty",
		"USER=" + account,
		"LOGNAME=" + account,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
		"DOCKER_HOST=" + dockerHost,
		"DOCKER_CONFIG=/usr/share/empty",
		"AWS_PAGER=",
		"AWS_CA_BUNDLE=/etc/pki/tls/cert.pem",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true",
		"AWS_CLI_AUTO_PROMPT=off",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONPYCACHEPREFIX=/dev/null",
		"PYTHONNOUSERSITE=1",
		"GO_EDGE_RELEASE_PYTHON_POLICY=" + policy,
		"GO_EDGE_RELEASE_PYTHON_LAUNCHER=" + launcher,
		"GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256=" + launcherSHA256,
		"GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES=",
		"GO_EDGE_RELEASE_DOCKER_HOST_MODE=" + dockerHostMode,
	}
	pythonArguments := append([]string{pythonPath, "-S", "-B", "-s", "-X", "pycache_prefix=/dev/null"}, arguments...)
	if err := syscall.Exec(pythonPath, pythonArguments, environment); err != nil {
		fail("cannot execute fixed Python interpreter: %v", err)
	}
}
