//go:build !linux

package runtime

import (
	"errors"
	"fmt"
	"os/exec"
)

type loopbackPolicy struct{}

func validateLoopbackPolicy(value string) error {
	if value == "" || value == "disabled" {
		return nil
	}
	return fmt.Errorf("loopback-policy %q is unavailable on this platform", value)
}

func newLoopbackPolicy(mode, controlURL, token string, ports ...string) (*loopbackPolicy, error) {
	if mode == "" || mode == "disabled" {
		return nil, nil
	}
	return nil, errors.New("OS loopback owner policy is supported only on Linux")
}

func (p *loopbackPolicy) cleanup() {}
func (p *loopbackPolicy) prepareWorker(stateDir, dir, tmp string, cmd *exec.Cmd, inspector bool) (bool, error) {
	return false, nil
}
