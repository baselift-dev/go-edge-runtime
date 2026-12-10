//go:build linux

package runtime

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestValidateLoopbackPolicy(t *testing.T) {
	for _, value := range []string{"", "disabled", "best-effort", "required", "REQUIRED"} {
		if err := validateLoopbackPolicy(value); err != nil {
			t.Fatalf("%q: %v", value, err)
		}
	}
	if err := validateLoopbackPolicy("allow"); err == nil {
		t.Fatal("accepted unknown loopback policy")
	}
}

func TestPolicyPorts(t *testing.T) {
	ports, err := policyPorts("http://127.0.0.1:41234", "9000", "41234")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != 9000 || ports[1] != 41234 {
		t.Fatalf("deduplicated ports: %v", ports)
	}
	if _, err := policyPorts("http://127.0.0.1:0", "9000"); err == nil {
		t.Fatal("accepted an unusable control port")
	}
	if _, err := policyPorts("http://127.0.0.1:41234", "0"); err == nil {
		t.Fatal("accepted a dynamic public port")
	}
}

func TestLoopbackInspectorDefersCredentialDropToPinnedEngine(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required to exercise the owner-policy credential transition")
	}
	state, worker, temporary := t.TempDir(), t.TempDir(), t.TempDir()
	policy := &loopbackPolicy{mode: "required"}
	command := exec.Command("true")
	deferred, err := policy.prepareWorker(state, worker, temporary, command, true)
	if err != nil {
		t.Fatal(err)
	}
	if !deferred || command.SysProcAttr != nil && command.SysProcAttr.Credential != nil {
		t.Fatalf("inspector credential was applied before the pinned engine: deferred=%v attr=%+v", deferred, command.SysProcAttr)
	}
	environment := strings.Join(command.Env, "\n")
	if !strings.Contains(environment, "GO_EDGE_ENGINE_DROP_UID=65532") || !strings.Contains(environment, "GO_EDGE_ENGINE_DROP_GID=65532") {
		t.Fatalf("missing fixed engine identity: %q", environment)
	}
}
