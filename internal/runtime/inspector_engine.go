package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Docker injects the exact independent engine artifacts with -X. External
// manifests remain useful provenance, but cannot authorize a substituted
// archive or CLI by changing their self-declared checksums.
var builtInspectorArchiveSHA256 string
var builtInspectorCLISHA256 string

func validBuiltDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Only a standalone engine with the host inspector extension can expose user
// targets. Verify the exact compiler archive before accepting inspector flags;
// the stock standalone engine silently ignores these host environment values.
func verifyInspectorEngine() error { return verifyStandaloneCapability("standalone-inspector-v5") }

func verifyRuntimeInitEngine() error {
	if err := verifyStandaloneCapability("runtime-init-v1"); err != nil {
		return fmt.Errorf("exact user runtime initialization requires the patched Deno engine: %w", err)
	}
	return nil
}

func verifyStandaloneCapability(required string) error {
	if !validBuiltDigest(builtInspectorArchiveSHA256) {
		return errors.New("independent Deno engine archive checksum was not embedded at build time")
	}
	cache := os.Getenv("DENO_COMPILE_CACHE")
	if cache == "" {
		return fmt.Errorf("%s requires an independent Deno engine in DENO_COMPILE_CACHE", required)
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if runtime.GOOS != "linux" || arch == "" {
		return fmt.Errorf("%s is unavailable for this platform", required)
	}
	directory := filepath.Join(cache, "dl", "release", "v2.1.4")
	data, err := os.ReadFile(filepath.Join(directory, "go-edge-engine.json"))
	if err != nil {
		return fmt.Errorf("%s requires a standalone engine capability manifest: %w", required, err)
	}
	var manifest struct {
		Schema        int      `json:"schema"`
		Engine        string   `json:"engine"`
		Version       string   `json:"version"`
		Target        string   `json:"target"`
		Archive       string   `json:"archive"`
		ArchiveSHA256 string   `json:"archive_sha256"`
		Capabilities  []string `json:"capabilities"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("read inspector engine manifest: %w", err)
	}
	target := arch + "-unknown-linux-gnu"
	want := "denort-" + target + ".zip"
	capable := false
	for _, capability := range manifest.Capabilities {
		capable = capable || capability == required
	}
	if manifest.Schema != 1 || manifest.Engine != "deno" || manifest.Version != "2.1.4" || manifest.Target != target || manifest.Archive != want || !capable {
		return fmt.Errorf("standalone engine manifest does not provide %s", required)
	}
	file, err := os.Open(filepath.Join(directory, want))
	if err != nil {
		return fmt.Errorf("open standalone engine archive: %w", err)
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(digest.Sum(nil))
	if manifest.ArchiveSHA256 != builtInspectorArchiveSHA256 {
		return errors.New("standalone engine manifest checksum does not match the built-in archive checksum")
	}
	if actual != builtInspectorArchiveSHA256 {
		return errors.New("standalone inspector engine archive checksum mismatch")
	}
	return nil
}

// Stock Deno 2.1.4 binds port zero but advertises zero instead of the selected
// port. The independent CLI with the same InspectorServer patch can report the
// actual private address without releasing and racing for a reserved socket.
func verifiedEngineCLI() (string, error) {
	if !validBuiltDigest(builtInspectorCLISHA256) {
		return "", errors.New("independent Deno CLI checksum was not embedded at build time")
	}
	cache := os.Getenv("DENO_COMPILE_CACHE")
	data, err := os.ReadFile(filepath.Join(cache, "dl", "release", "v2.1.4", "go-edge-engine.json"))
	if err != nil {
		return "", err
	}
	var manifest struct {
		CLISHA256    string   `json:"deno_cli_sha256"`
		Capabilities []string `json:"capabilities"`
	}
	if err = json.Unmarshal(data, &manifest); err != nil {
		return "", err
	}
	capable := false
	for _, capability := range manifest.Capabilities {
		capable = capable || capability == "main-inspector-ephemeral-v1"
	}
	if !capable {
		return "", errors.New("independent engine requires the patched Deno CLI extension")
	}
	path, err := filepath.Abs(filepath.Join(cache, "deno"))
	if err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err = io.Copy(digest, file); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(digest.Sum(nil))
	if manifest.CLISHA256 != builtInspectorCLISHA256 {
		return "", errors.New("independent inspector Deno CLI manifest checksum does not match the built-in checksum")
	}
	if actual != builtInspectorCLISHA256 {
		return "", errors.New("independent inspector Deno CLI checksum mismatch")
	}
	return path, nil
}

// Older stock engines remain explicitly on the process-sampling path. A
// package advertising this private protocol must pass the archive hash check.
func hasResourceEngine() (bool, error) {
	cache := os.Getenv("DENO_COMPILE_CACHE")
	if cache == "" {
		return false, nil
	}
	data, err := os.ReadFile(filepath.Join(cache, "dl", "release", "v2.1.4", "go-edge-engine.json"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var manifest struct {
		Capabilities []string `json:"capabilities"`
	}
	if err = json.Unmarshal(data, &manifest); err != nil {
		return false, err
	}
	for _, capability := range manifest.Capabilities {
		if capability == "isolate-resources-v3" {
			err = verifyStandaloneCapability(capability)
			return err == nil, err
		}
	}
	return false, nil
}
