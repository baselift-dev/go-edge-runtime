//go:build !linux

package runtime

import (
	"errors"
	"os"
)

func newInspectorControlSocketpair() (*os.File, *os.File, error) {
	return nil, nil, errors.New("inspector control Unix socketpair is supported only on Linux")
}

func verifyInspectorWorkerIdentity(pid int) error {
	return errors.New("inspector worker identity verification is supported only on Linux")
}
