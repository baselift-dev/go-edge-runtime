//go:build !cgo

package inference

import "fmt"

func openNative([]byte) (nativeSession, error) {
	return nil, fmt.Errorf("ONNX inference requires a build with CGO_ENABLED=1 and Microsoft ONNX Runtime 1.20.1")
}

func ReleaseAllocatorMemory() {}
