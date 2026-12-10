//go:build !linux

package runtime

func containerPIDsReader(_ func(string) ([]byte, error)) func() (uint64, uint64, bool) {
	return func() (uint64, uint64, bool) { return 0, 0, false }
}

func pidsPressure(_, _ uint64) bool { return false }
