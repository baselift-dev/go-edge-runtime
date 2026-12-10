package runtime

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestEngineBuildAttestationUsesOnlyEmbeddedPins(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("engine packages support Linux amd64 and arm64")
	}
	previousArchive, previousCLI := builtInspectorArchiveSHA256, builtInspectorCLISHA256
	builtInspectorArchiveSHA256 = strings.Repeat("a", 64)
	builtInspectorCLISHA256 = strings.Repeat("b", 64)
	t.Cleanup(func() {
		builtInspectorArchiveSHA256, builtInspectorCLISHA256 = previousArchive, previousCLI
	})

	data, err := EngineBuildAttestation()
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	expectedTarget := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH] + "-unknown-linux-gnu"
	if len(value) != 7 || value["schema"] != "go-edge-runtime-engine-pins-v1" || value["engine"] != "deno" || value["version"] != "2.1.4" || value["target"] != expectedTarget || value["archive_sha256"] != strings.Repeat("a", 64) || value["deno_cli_sha256"] != strings.Repeat("b", 64) {
		t.Fatalf("unexpected attestation: %s", data)
	}
	capabilities, ok := value["required_capabilities"].([]any)
	expectedCapabilities := engineBuildCapabilities()
	if !ok || len(capabilities) != len(expectedCapabilities) {
		t.Fatalf("unexpected capabilities: %#v", value["required_capabilities"])
	}
	for index, expected := range expectedCapabilities {
		if capabilities[index] != expected {
			t.Fatalf("capability %d = %#v, want %q", index, capabilities[index], expected)
		}
	}
}

func TestEngineBuildAttestationRejectsMissingOrMalformedPins(t *testing.T) {
	previousArchive, previousCLI := builtInspectorArchiveSHA256, builtInspectorCLISHA256
	t.Cleanup(func() {
		builtInspectorArchiveSHA256, builtInspectorCLISHA256 = previousArchive, previousCLI
	})
	for _, test := range []struct {
		name, archive, cli, message string
	}{
		{"missing archive", "", strings.Repeat("b", 64), "archive checksum"},
		{"malformed archive", strings.Repeat("z", 64), strings.Repeat("b", 64), "archive checksum"},
		{"missing CLI", strings.Repeat("a", 64), "", "CLI checksum"},
		{"malformed CLI", strings.Repeat("a", 64), strings.Repeat("z", 64), "CLI checksum"},
	} {
		t.Run(test.name, func(t *testing.T) {
			builtInspectorArchiveSHA256, builtInspectorCLISHA256 = test.archive, test.cli
			if _, err := EngineBuildAttestation(); err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("got %v, want error containing %q", err, test.message)
			}
		})
	}
}
