package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

type compiledSource struct {
	Exists   bool
	RealPath string
	Hash     [32]byte
	Size     int64
}
type compiledEntry struct {
	path    string
	sources map[string]compiledSource
	size    int64
	used    uint64
}
type compiledCache struct {
	mu                  sync.Mutex
	entries             map[string]*compiledEntry
	pending             map[string]chan struct{}
	bytes               int64
	clock, hits, builds uint64
	// maxBytes and maxEntries override the built-in limits when positive
	// (Config.CompiledCacheMaxBytes / CompiledCacheMaxEntries).
	maxBytes   int64
	maxEntries int
	// validateSources is an immutable test seam. Production caches leave it nil
	// and use sameCompiledSourcesContext.
	validateSources func(context.Context, map[string]compiledSource) bool
}

const compiledCacheMaxBytes int64 = 768 << 20

// limitBytes is the configured byte limit of the cache, or the built-in one.
func (c *compiledCache) limitBytes() int64 {
	if c.maxBytes > 0 {
		return c.maxBytes
	}
	return compiledCacheMaxBytes
}

type compiledCacheMetrics struct {
	Entries           int    `json:"entries"`
	Pending           int    `json:"pending"`
	Bytes             int64  `json:"bytes"`
	MaxBytes          int64  `json:"maxBytes"`
	Hits              uint64 `json:"hits"`
	Builds            uint64 `json:"builds"`
	ActiveCompiles    uint64 `json:"activeCompiles"`
	MaxActiveCompiles uint64 `json:"maxActiveCompiles"`
}

func (m *Manager) compiledMetrics() compiledCacheMetrics {
	m.compiledCache.mu.Lock()
	metrics := compiledCacheMetrics{
		Entries:  len(m.compiledCache.entries),
		Pending:  len(m.compiledCache.pending),
		Bytes:    m.compiledCache.bytes,
		MaxBytes: m.compiledCache.limitBytes(),
		Hits:     m.compiledCache.hits,
		Builds:   m.compiledCache.builds,
	}
	m.compiledCache.mu.Unlock()

	m.compileMu.Lock()
	metrics.ActiveCompiles = m.activeCompiles
	metrics.MaxActiveCompiles = m.maxActiveCompiles
	m.compileMu.Unlock()
	return metrics
}

// These relative capabilities resolve against the executing worker's private
// directory, as verified against the pinned standalone runtime. Write remains
// restricted to tmp; it never includes the executable or cached template.
func relocatablePermissions(args []string, dir, tmp string) []string {
	result := append([]string(nil), args...)
	for i, arg := range result {
		if !strings.HasPrefix(arg, "--allow-read=") && !strings.HasPrefix(arg, "--allow-write=") {
			continue
		}
		key, raw, _ := strings.Cut(arg, "=")
		paths := strings.Split(raw, ",")
		for j, path := range paths {
			if path == dir {
				paths[j] = "."
			} else if path == tmp {
				paths[j] = "./tmp"
			}
		}
		result[i] = key + "=" + strings.Join(paths, ",")
	}
	return result
}

func compiledKey(dir, root, entry string, args []string) string {
	// Read before sealing: the application map and runtime overlays contain
	// stable absolute URLs, independent of a particular worker's directory.
	importMap, err := os.ReadFile(filepath.Join(dir, "engine-import-map.json"))
	if err != nil {
		return ""
	}
	copyArgs := append([]string(nil), args...)
	for i, arg := range copyArgs {
		if arg == "--import-map="+filepath.Join(dir, "engine-import-map.json") {
			copyArgs[i] = "--import-map=<worker>"
		}
	}
	raw, _ := json.Marshal([]any{root, entry, copyArgs, string(importMap)})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func sourceState(path string) (compiledSource, bool) {
	return sourceStateContext(context.Background(), path)
}

// sourceStateContext resolves legitimate source symlinks, then opens the
// resolved final component with Linux non-blocking/no-follow semantics. The
// pre-open lstat rejects known FIFOs, devices and sockets without touching
// them; O_NONBLOCK and O_NOFOLLOW close the replacement race before fstat.
func sourceStateContext(ctx context.Context, path string) (compiledSource, bool) {
	if err := ctx.Err(); err != nil {
		return compiledSource{}, false
	}
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return compiledSource{}, true
	}
	if err != nil {
		return compiledSource{}, false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return compiledSource{}, false
	}
	before, err := os.Lstat(real)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > 16<<20 {
		return compiledSource{}, false
	}
	file, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return compiledSource{}, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 16<<20 || !os.SameFile(before, info) {
		return compiledSource{}, false
	}
	h := sha256.New()
	var n int64
	buffer := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return compiledSource{}, false
		}
		read, readErr := file.Read(buffer)
		if read > 0 {
			n += int64(read)
			if n > 16<<20 {
				return compiledSource{}, false
			}
			_, _ = h.Write(buffer[:read])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return compiledSource{}, false
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return compiledSource{Exists: true, RealPath: real, Hash: sum, Size: n}, true
}

func snapshotCompiledSources(paths []string) (map[string]compiledSource, bool) {
	return snapshotCompiledSourcesContext(context.Background(), paths)
}

func snapshotCompiledSourcesContext(ctx context.Context, paths []string) (map[string]compiledSource, bool) {
	if len(paths) == 0 {
		return nil, false
	}
	all := map[string]bool{}
	for _, path := range paths {
		all[path] = true
		// Track absence too: a newly created package or Deno configuration can
		// change interpretation/resolution even when source bytes did not change.
		for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
			for _, name := range []string{"package.json", "deno.json", "deno.jsonc"} {
				all[filepath.Join(parent, name)] = true
			}
			if parent == filepath.Dir(parent) {
				break
			}
		}
	}
	if len(all) > 2048 {
		return nil, false
	}
	result := make(map[string]compiledSource, len(all))
	var size int64
	for path := range all {
		state, ok := sourceStateContext(ctx, path)
		if !ok {
			return nil, false
		}
		result[path] = state
		size += state.Size
		if size > 32<<20 {
			return nil, false
		}
	}
	return result, true
}

func sameCompiledSources(sources map[string]compiledSource) bool {
	return sameCompiledSourcesContext(context.Background(), sources)
}

func sameCompiledSourcesContext(ctx context.Context, sources map[string]compiledSource) bool {
	for path, previous := range sources {
		current, ok := sourceStateContext(ctx, path)
		if !ok || current != previous {
			return false
		}
	}
	return len(sources) != 0
}

// A preparation only blocks peers for the same key, and waiting remains
// cancellable. Independent services never wait for another graph's downloads.
func (c *compiledCache) begin(ctx context.Context, key, dir string) (string, func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		output, hit, build, err := c.linkContext(ctx, key, dir)
		if err != nil {
			return "", nil, err
		}
		if hit {
			return output, nil, nil
		}
		c.mu.Lock()
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return "", nil, err
		}
		// A producer may have published a new identity after linkContext saw a
		// miss. Validate that entry instead of declaring a second producer. A
		// valid entry whose hard link failed deliberately falls back to a build.
		if !build && c.entries[key] != nil {
			c.mu.Unlock()
			continue
		}
		if done := c.pending[key]; done != nil {
			c.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return "", nil, ctx.Err()
			}
		}
		if c.pending == nil {
			c.pending = map[string]chan struct{}{}
		}
		done := make(chan struct{})
		c.pending[key] = done
		c.mu.Unlock()
		finish := func() { c.mu.Lock(); delete(c.pending, key); close(done); c.mu.Unlock() }
		return "", finish, nil
	}
}

// link is retained for focused, single-threaded cache tests.
func (c *compiledCache) link(key, dir string) (string, bool) {
	output, hit, _, _ := c.linkContext(context.Background(), key, dir)
	return output, hit
}

// linkContext performs every source stat/hash without holding mu. A heap entry
// pointer is a non-reusable identity while this function retains it: after
// validation, the second lock accepts the result only if the map still contains
// that exact pointer. The final hard link is created under mu, before eviction
// can remove the cache name, and remains a private immutable worker lease.
// The build result is true only when a valid entry could not be hard-linked and
// the caller should fall back to compiling without spinning on that entry.
func (c *compiledCache) linkContext(ctx context.Context, key, dir string) (output string, hit, build bool, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", false, false, err
		}
		c.mu.Lock()
		entry := c.entries[key]
		validator := c.validateSources
		c.mu.Unlock()
		if entry == nil || key == "" {
			return "", false, false, nil
		}

		info, statErr := os.Lstat(entry.path)
		executableValid := statErr == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0500 && info.Size() >= 0 && info.Size() == entry.size
		sourcesValid := false
		if executableValid {
			if validator != nil {
				sourcesValid = validator(ctx, entry.sources)
			} else {
				sourcesValid = sameCompiledSourcesContext(ctx, entry.sources)
			}
		}
		if err := ctx.Err(); err != nil {
			return "", false, false, err
		}

		c.mu.Lock()
		if c.entries[key] != entry {
			c.mu.Unlock()
			continue
		}
		if !executableValid || !sourcesValid {
			c.remove(key)
			c.mu.Unlock()
			return "", false, false, nil
		}
		output = filepath.Join(dir, "edge-worker")
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return "", false, false, err
		}
		if linkErr := os.Link(entry.path, output); linkErr != nil {
			c.mu.Unlock()
			return "", false, true, nil
		}
		c.clock++
		entry.used = c.clock
		c.hits++
		c.mu.Unlock()
		return output, true, false, nil
	}
}

// remove updates the logical accounting even when an already-missing cache
// file cannot be unlinked. It is called only while mu is held.
func (c *compiledCache) remove(key string) {
	entry, ok := c.entries[key]
	if !ok {
		return
	}
	_ = os.Remove(entry.path)
	delete(c.entries, key)
	if entry.size >= 0 && entry.size <= c.bytes {
		c.bytes -= entry.size
	} else {
		// FileInfo sizes are non-negative, but fail closed if accounting was
		// ever corrupted instead of allowing a negative or wrapped metric.
		c.bytes = 0
	}
}

func (c *compiledCache) add(key, output, state string, sources map[string]compiledSource, capacity int) {
	if key == "" {
		return
	}
	limit := c.limitBytes()
	if c.bytes < 0 || c.bytes > limit {
		// bytes is internal accounting rather than user input. If its invariant
		// is ever violated, discard the index instead of risking overflow or
		// reporting a negative cache size.
		for existing := range c.entries {
			_ = os.Remove(c.entries[existing].path)
			delete(c.entries, existing)
		}
		c.bytes = 0
	}
	if capacity > 16 {
		capacity = 16
	}
	// A configured entry limit may hold more services than the worker-pool
	// size; the byte limit still bounds the disk the cache occupies.
	if c.maxEntries > capacity {
		capacity = c.maxEntries
	}
	if capacity < 1 {
		capacity = 1
	}
	info, err := os.Stat(output)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > limit {
		return
	}
	size := info.Size()
	root := filepath.Join(state, "compiled-cache")
	if os.MkdirAll(root, 0700) != nil || os.Chmod(output, 0500) != nil {
		return
	}
	path := filepath.Join(root, key)
	if os.Link(output, path) != nil {
		return
	}
	if c.entries == nil {
		c.entries = map[string]*compiledEntry{}
	}
	for len(c.entries) >= capacity || c.bytes > limit-size {
		var oldest string
		for key, entry := range c.entries {
			if oldest == "" || entry.used < c.entries[oldest].used {
				oldest = key
			}
		}
		if oldest == "" {
			_ = os.Remove(path)
			return
		}
		c.remove(oldest)
	}
	c.clock++
	c.builds++
	c.bytes += size
	c.entries[key] = &compiledEntry{path: path, sources: sources, size: size, used: c.clock}
}
