//go:build cgo

package inference

/*
#cgo linux LDFLAGS: -ldl
#include "bridge.h"
*/
import "C"
import (
	"context"
	"fmt"
	"os"
	"sync"
	"unsafe"
)

var initialize sync.Once
var initializeError error

func initNative() error {
	initialize.Do(func() {
		path := os.Getenv("ONNXRUNTIME_LIB")
		if path == "" {
			path = "libonnxruntime.so.1.20.1"
		}
		p := C.CString(path)
		defer C.free(unsafe.Pointer(p))
		initializeError = ortError(C.edge_ort_init(p))
	})
	return initializeError
}
func ortError(p *C.char) error {
	if p == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(p))
	return fmt.Errorf("%s", C.GoString(p))
}

type session struct {
	ptr             *C.EdgeSession
	inputs, outputs []string
}

func openNative(model []byte) (nativeSession, error) {
	if err := initNative(); err != nil {
		return nil, fmt.Errorf("initialize ONNX Runtime: %w", err)
	}
	p := C.CBytes(model)
	defer C.free(p)
	s := &session{}
	if err := ortError(C.edge_ort_session(p, C.size_t(len(model)), &s.ptr)); err != nil {
		return nil, err
	}
	for output := 0; output < 2; output++ {
		var names []string
		for i := 0; i < int(C.edge_ort_count(s.ptr, C.int(output))); i++ {
			names = append(names, C.GoString(C.edge_ort_name(s.ptr, C.int(output), C.size_t(i))))
		}
		if output == 0 {
			s.inputs = names
		} else {
			s.outputs = names
		}
	}
	return s, nil
}
func (s *session) names() ([]string, []string) {
	return append([]string{}, s.inputs...), append([]string{}, s.outputs...)
}
func (s *session) close() { C.edge_ort_close(s.ptr); s.ptr = nil }
func (s *session) run(ctx context.Context, inputs map[string]Tensor) (map[string]Tensor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keys := tensorKeys(inputs)
	names := C.calloc(C.size_t(len(keys)+1), C.size_t(unsafe.Sizeof(uintptr(0))))
	defer C.free(names)
	values := C.calloc(C.size_t(len(keys)+1), C.size_t(unsafe.Sizeof(uintptr(0))))
	defer C.free(values)
	nameSlice := unsafe.Slice((**C.char)(names), len(keys))
	valueSlice := unsafe.Slice((**C.OrtValue)(values), len(keys))
	// All tensor/name memory is C-owned while ORT may retain input pointers.
	for i, key := range keys {
		tensor := inputs[key]
		kind, err := tensor.validate()
		if err != nil {
			return nil, err
		}
		nameSlice[i] = C.CString(key)
		defer C.free(unsafe.Pointer(nameSlice[i]))
		shape := C.calloc(C.size_t(len(tensor.Dims)+1), 8)
		defer C.free(shape)
		shapeSlice := unsafe.Slice((*C.int64_t)(shape), len(tensor.Dims))
		for n, d := range tensor.Dims {
			shapeSlice[n] = C.int64_t(d)
		}
		if tensor.Type == "string" {
			strings := C.calloc(C.size_t(len(tensor.Strings)+1), C.size_t(unsafe.Sizeof(uintptr(0))))
			defer C.free(strings)
			stringSlice := unsafe.Slice((**C.char)(strings), len(tensor.Strings))
			for n, v := range tensor.Strings {
				stringSlice[n] = C.CString(v)
				defer C.free(unsafe.Pointer(stringSlice[n]))
			}
			err = ortError(C.edge_ort_strings((**C.char)(strings), (*C.int64_t)(shape), C.size_t(len(tensor.Dims)), C.size_t(len(tensor.Strings)), &valueSlice[i]))
		} else {
			data := C.malloc(1)
			if len(tensor.Data) > 0 {
				C.free(data)
				data = C.CBytes(tensor.Data)
			}
			defer C.free(data)
			err = ortError(C.edge_ort_tensor(data, C.size_t(len(tensor.Data)), (*C.int64_t)(shape), C.size_t(len(tensor.Dims)), C.int(kind), &valueSlice[i]))
		}
		if err != nil {
			return nil, err
		}
		defer C.edge_ort_release(valueSlice[i])
	}
	outputs := C.calloc(C.size_t(len(s.outputs)+1), C.size_t(unsafe.Sizeof(uintptr(0))))
	defer C.free(outputs)
	outputSlice := unsafe.Slice((**C.OrtValue)(outputs), len(s.outputs))
	defer func() {
		for _, v := range outputSlice {
			C.edge_ort_release(v)
		}
	}()
	var options *C.OrtRunOptions
	if err := ortError(C.edge_ort_run_options(&options)); err != nil {
		return nil, err
	}
	defer C.edge_ort_release_options(options)
	finished := make(chan struct{})
	cancelled := make(chan struct{})
	go func() {
		defer close(cancelled)
		select {
		case <-ctx.Done():
			C.edge_ort_cancel(options)
		case <-finished:
		}
	}()
	err := ortError(C.edge_ort_run(s.ptr, options, (**C.char)(names), (**C.OrtValue)(values), C.size_t(len(keys)), (**C.OrtValue)(outputs)))
	close(finished)
	<-cancelled
	if err != nil {
		return nil, err
	}
	result := map[string]Tensor{}
	for i, v := range outputSlice {
		var kind C.int
		var shape *C.int64_t
		var rank, bytes C.size_t
		var data unsafe.Pointer
		if err := ortError(C.edge_ort_output(v, &kind, &shape, &rank, &data, &bytes)); err != nil {
			return nil, err
		}
		if uint64(bytes) > 256<<20 {
			C.free(unsafe.Pointer(shape))
			return nil, fmt.Errorf("ONNX output exceeds 256 MiB")
		}
		dims := make([]int64, int(rank))
		for j, d := range unsafe.Slice(shape, int(rank)) {
			dims[j] = int64(d)
		}
		C.free(unsafe.Pointer(shape))
		name := ""
		for key, t := range types {
			if t.id == int(kind) {
				name = key
				break
			}
		}
		result[s.outputs[i]] = Tensor{Type: name, Dims: dims, Data: C.GoBytes(data, C.int(bytes))}
	}
	return result, nil
}

// ReleaseAllocatorMemory returns unused C allocator pages without closing live sessions.
func ReleaseAllocatorMemory() { C.edge_release_allocator_memory() }
