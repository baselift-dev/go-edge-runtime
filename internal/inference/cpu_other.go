//go:build !linux

package inference

// The server supervisor currently targets Linux. Other platforms can still use
// the inference package without claiming Linux resource accounting.
func measureThreadCPU(func(uint64)) func() { return func() {} }
