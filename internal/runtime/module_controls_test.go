package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPackageJSONDiscoveryAndExplicitNodeModulesConfig(t *testing.T) {
	root := t.TempDir()
	service := filepath.Join(root, "functions", "service")
	if err := os.MkdirAll(service, 0700); err != nil {
		t.Fatal(err)
	}
	if discoversPackageJSON(service) {
		t.Fatal("package.json unexpectedly discovered")
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !discoversPackageJSON(service) {
		t.Fatal("ancestor package.json was not discovered")
	}

	config := filepath.Join(service, "deno.jsonc")
	if err := os.WriteFile(config, []byte("{ // resolver mode\n  \"nodeModulesDir\": \"auto\",\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !configSetsNodeModules(config) {
		t.Fatal("explicit nodeModulesDir was not detected")
	}
	if err := os.WriteFile(config, []byte("{\"imports\": {}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if configSetsNodeModules(config) {
		t.Fatal("config without nodeModulesDir was detected")
	}
}

func TestDenyAllNetworkRetainsOnlyPrivateLoopbackBridge(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "worker")
	tmp := filepath.Join(dir, "tmp")
	options := WorkerOptions{Permissions: map[string]any{
		"allow_all":  false,
		"allow_net":  nil,
		"deny_net":   []any{},
		"allow_read": []any{},
	}}
	args, err := permissionArgs(options, root, dir, tmp)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--allow-net=127.0.0.1") {
		t.Fatalf("private bridge permission missing: %v", args)
	}
	if slices.Contains(args, "--deny-net") || slices.Contains(args, "--allow-net") {
		t.Fatalf("deny-all broadened or blocked the bridge: %v", args)
	}
}

func TestSubprocessAndFFIRemainDenied(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "worker")
	tmp := filepath.Join(dir, "tmp")
	options := WorkerOptions{Permissions: map[string]any{
		"allow_run": []any{"/bin/echo"},
		"allow_ffi": []any{"/lib/libexample.so"},
	}}
	args, err := permissionArgs(options, root, dir, tmp)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--deny-run") || !slices.Contains(args, "--deny-ffi") {
		t.Fatalf("public subprocess/FFI denials were lost: %v", args)
	}
}

func TestAllowAllUsesDenoAllWithPublicRuntimeDenials(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "worker")
	tmp := filepath.Join(dir, "tmp")
	args, err := permissionArgs(WorkerOptions{Permissions: map[string]any{"allow_all": true}}, root, dir, tmp)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--allow-net") || !slices.Contains(args, "--allow-read") || !slices.Contains(args, "--allow-write") || !slices.Contains(args, "--allow-import") || !slices.Contains(args, "--allow-sys") || !slices.Contains(args, "--deny-env") || !slices.Contains(args, "--deny-run") || !slices.Contains(args, "--deny-ffi") {
		t.Fatalf("allow-all did not retain runtime boundaries: %v", args)
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--allow-read=") || strings.HasPrefix(arg, "--allow-write=") || strings.HasPrefix(arg, "--allow-net=") {
			t.Fatalf("allow-all was narrowed by an injected capability: %v", args)
		}
	}
}
