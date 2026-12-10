// Package inference owns independent Microsoft ONNX Runtime sessions. It does
// not link or launch the Supabase Edge Runtime executable.
package inference

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"unicode/utf8"

	"github.com/zeebo/xxh3"
)

type Tensor struct {
	Type    string   `json:"type"`
	Data    []byte   `json:"data,omitempty"`
	Strings []string `json:"strings,omitempty"`
	Dims    []int64  `json:"dims"`
}
type Info struct {
	ID      string   `json:"sessionId"`
	Inputs  []string `json:"inputNames"`
	Outputs []string `json:"outputNames"`
}
type nativeSession interface {
	names() ([]string, []string)
	run(context.Context, map[string]Tensor) (map[string]Tensor, error)
	close()
}
type entry struct {
	native nativeSession
	info   Info
	mu     sync.RWMutex
	owners map[string]bool
}
type Store struct {
	mu           sync.Mutex
	sessions     map[string]*entry
	closed       bool
	gteMu        sync.Mutex
	gteTokenizer *tokenizer
	gteID        string
}

type ownerKey struct{}

func WithOwner(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, ownerKey{}, owner)
}
func ownerOf(ctx context.Context) string { owner, _ := ctx.Value(ownerKey{}).(string); return owner }
func (s *Store) Load(ctx context.Context, model []byte) (Info, error) {
	if len(model) == 0 {
		return Info{}, fmt.Errorf("empty ONNX model")
	}
	if len(model) > 256<<20 {
		return Info{}, fmt.Errorf("ONNX model exceeds 256 MiB")
	}
	id := fmt.Sprintf("%016x", xxh3.Hash(model))
	var modelURL *url.URL
	if utf8.Valid(model) {
		if u, err := url.Parse(string(model)); err == nil && u.IsAbs() {
			modelURL = u
			id = urlID(u.String())
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Info{}, fmt.Errorf("inference store is closed")
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	if e := s.sessions[id]; e != nil {
		if owner := ownerOf(ctx); owner != "" {
			e.owners[owner] = true
		}
		return e.info, nil
	}
	if modelURL != nil {
		var err error
		model, err = cachedDownload(ctx, "model", modelURL, id, 256<<20)
		if err != nil {
			return Info{}, err
		}
	}
	native, err := openNative(model)
	if err != nil {
		return Info{}, err
	}
	if err := ctx.Err(); err != nil {
		native.close()
		return Info{}, err
	}
	inputs, outputs := native.names()
	info := Info{ID: id, Inputs: inputs, Outputs: outputs}
	if s.sessions == nil {
		s.sessions = map[string]*entry{}
	}
	e := &entry{native: native, info: info, owners: map[string]bool{}}
	if owner := ownerOf(ctx); owner != "" {
		e.owners[owner] = true
	}
	s.sessions[id] = e
	return info, nil
}
func (s *Store) retain(ctx context.Context, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sessions[id]
	if e == nil || ctx.Err() != nil {
		return false
	}
	if owner := ownerOf(ctx); owner != "" {
		e.owners[owner] = true
	}
	return true
}
func (s *Store) ReleaseOwner(owner string) {
	// Worker retirement only releases ownership. The main runtime performs the
	// explicit /ai/cleanup operation after it observes that no user workers are
	// active, matching native's delayed unused-session collection semantics.
	s.mu.Lock()
	for _, e := range s.sessions {
		delete(e.owners, owner)
	}
	s.mu.Unlock()
}
func (s *Store) Cleanup() int {
	s.gteMu.Lock()
	defer s.gteMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, e := range s.sessions {
		if len(e.owners) > 0 {
			continue
		}
		e.mu.Lock()
		e.native.close()
		e.mu.Unlock()
		delete(s.sessions, id)
		if s.gteID == id {
			s.gteID = ""
		}
		n++
	}
	return n
}
func (s *Store) Run(ctx context.Context, id string, inputs map[string]Tensor) (map[string]Tensor, error) {
	s.mu.Lock()
	e := s.sessions[id]
	if e != nil {
		e.mu.RLock()
	}
	s.mu.Unlock()
	if e == nil {
		return nil, fmt.Errorf("ONNX session not found: %s", id)
	}
	defer e.mu.RUnlock()
	ctx, finish := beginCPU(ctx)
	defer finish()
	return e.native.run(ctx, inputs)
}
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, e := range s.sessions {
		e.mu.Lock()
		e.native.close()
		e.mu.Unlock()
	}
	s.sessions = nil
}

var types = map[string]struct{ id, width int }{"float32": {1, 4}, "uint8": {2, 1}, "int8": {3, 1}, "uint16": {4, 2}, "int16": {5, 2}, "int32": {6, 4}, "int64": {7, 8}, "string": {8, 0}, "bool": {9, 1}, "float64": {11, 8}, "uint32": {12, 4}, "uint64": {13, 8}}

func (t Tensor) validate() (int, error) {
	typ, ok := types[t.Type]
	if !ok {
		return 0, fmt.Errorf("Unsupported type: %s", t.Type)
	}
	n := int64(1)
	for _, dim := range t.Dims {
		if dim < 0 || dim > 1<<30 || n != 0 && dim > (1<<30)/n {
			return 0, fmt.Errorf("invalid tensor dimensions")
		}
		n *= dim
	}
	actual := len(t.Strings)
	if typ.width > 0 {
		actual = len(t.Data) / typ.width
		if len(t.Data)%typ.width != 0 {
			return 0, fmt.Errorf("unaligned tensor data")
		}
	}
	if int64(actual) != n {
		return 0, fmt.Errorf("invalid tensor length! got '%d' expect '%d'", actual, n)
	}
	return typ.id, nil
}
func tensorKeys(inputs map[string]Tensor) []string {
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
