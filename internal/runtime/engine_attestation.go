package runtime

import (
	"encoding/json"
	"errors"
	"runtime"
)

const engineBuildVersion = "2.1.4"

func engineBuildCapabilities() []string {
	return []string{
		"standalone-inspector-v5",
		"main-inspector-ephemeral-v1",
		"isolate-resources-v3",
		"runtime-init-v1",
		"native-frame-v1",
	}
}

// EngineBuildAttestation returns only values compiled into this executable.
// It deliberately does not consult the engine manifest, environment, or cache:
// the release gate uses it to prove that the production and test binaries were
// linked to the independently captured engine archive and CLI.
func EngineBuildAttestation() ([]byte, error) {
	if !validBuiltDigest(builtInspectorArchiveSHA256) {
		return nil, errors.New("independent Deno engine archive checksum was not embedded at build time")
	}
	if !validBuiltDigest(builtInspectorCLISHA256) {
		return nil, errors.New("independent Deno CLI checksum was not embedded at build time")
	}
	architecture := map[string]string{
		"amd64": "x86_64",
		"arm64": "aarch64",
	}[runtime.GOARCH]
	if runtime.GOOS != "linux" || architecture == "" {
		return nil, errors.New("independent Deno engine attestation is unavailable for this platform")
	}
	return json.Marshal(struct {
		Schema               string   `json:"schema"`
		Engine               string   `json:"engine"`
		Version              string   `json:"version"`
		Target               string   `json:"target"`
		ArchiveSHA256        string   `json:"archive_sha256"`
		DenoCLISHA256        string   `json:"deno_cli_sha256"`
		RequiredCapabilities []string `json:"required_capabilities"`
	}{
		Schema:               "go-edge-runtime-engine-pins-v1",
		Engine:               "deno",
		Version:              engineBuildVersion,
		Target:               architecture + "-unknown-linux-gnu",
		ArchiveSHA256:        builtInspectorArchiveSHA256,
		DenoCLISHA256:        builtInspectorCLISHA256,
		RequiredCapabilities: engineBuildCapabilities(),
	})
}
