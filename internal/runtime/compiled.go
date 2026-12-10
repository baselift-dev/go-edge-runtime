package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Import-map prefix targets must be URL strings in Deno 2.1.4. Redirect
// undeclared absolute file URLs to an unsupported scheme so resolution remains
// fail-closed without the invalid `null` address diagnostic.
const compiledFileDenyPrefix = "go-edge-denied:///"

// Compile the user graph without executing application code. The independent
// Deno standalone loader supplies immutable modules and rejects runtime file or
// network imports absent from the captured graph (data URLs remain supported).
// CommonJS graphs are deliberately run through Deno's normal loader. Deno
// 2.1.4 standalone compilation cannot preserve require() of an ESM child (it
// emits "Expected to resolve main module, got Import instead"), while the
// native runtime accepts that graph. We still seal the import map before the
// fallback run so declared-module and remote-module controls remain active.
func (m *Manager) compileWorker(ctx context.Context, dir, root, applicationEntry, entry string, runArgs []string, noNpm, cacheable bool) (string, bool, error) {
	var cacheKey string
	if cacheable {
		cacheKey = compiledKey(dir, root, entry, runArgs)
		if cacheKey != "" {
			output, finish, err := m.compiledCache.begin(ctx, cacheKey, dir)
			if err != nil {
				return "", false, err
			}
			if output != "" {
				return output, true, nil
			}
			defer finish()
		}
	}
	cache := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cache, 0700); err != nil {
		return "", false, err
	}
	// Only the pinned compiler runtime download is shared. Package graphs and
	// compiler state are private to this preparation.
	shared := os.Getenv("DENO_COMPILE_CACHE")
	if shared == "" {
		shared = filepath.Join(m.stateDir, "compiler-runtime")
	}
	shared, err := filepath.Abs(shared)
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(filepath.Join(shared, "dl"), 0700); err != nil {
		return "", false, err
	}
	if err := os.Symlink(filepath.Join(shared, "dl"), filepath.Join(cache, "dl")); err != nil {
		return "", false, err
	}
	output := filepath.Join(dir, "edge-worker")
	environment := []string{"DENO_DIR=" + cache, "DENO_NO_UPDATE_CHECK=1", "NO_COLOR=1"}
	if noNpm {
		environment = append(environment, "DENO_NO_PACKAGE_JSON=1")
	}
	commonJS := commonJSService(root, applicationEntry)
	graph, err := m.sealCompiledGraph(ctx, root, dir, entry, runArgs, environment, !commonJS)
	if err != nil {
		return "", false, err
	}
	if commonJS {
		return "", false, nil
	}
	before, canCache := snapshotCompiledSourcesContext(ctx, graph.dependencies)
	args := append([]string{"compile", "--no-code-cache", "--output=" + output, "--include=" + entry}, runArgs[1:len(runArgs)-1]...)
	args = append(args, "--include="+filepath.Join(m.stateDir, "s3-worker.js"))
	args = append(args, m.bootstrap)
	releaseCompile, err := m.acquireCompile(ctx)
	if err != nil {
		return "", false, err
	}
	cmd := exec.CommandContext(ctx, m.Config.Deno, args...)
	cmd.Dir = root
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		cmd.Dir = dir
	}
	cmd.Env = environment
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	runErr := cmd.Run()
	releaseCompile()
	if runErr != nil {
		return "", false, fmt.Errorf("compile user worker: %w: %s", runErr, diagnostics.String())
	}
	if cacheKey != "" && canCache {
		// Resolve again through the sealed import map. A source edit can change
		// the graph after the first `deno info` but before or during compilation;
		// hashing only the initially enumerated files would then publish an image
		// with an incomplete invalidation set. A resolver error or any canonical
		// graph/source drift leaves this successful worker private and uncached.
		after, graphErr := m.resolveCompiledGraph(ctx, root, dir, entry, runArgs, environment)
		if graphErr == nil && sameCompiledGraph(graph, after) && sameCompiledSourcesContext(ctx, before) {
			m.compiledCache.mu.Lock()
			m.compiledCache.add(cacheKey, output, m.stateDir, before, m.Config.MaxParallelism)
			m.compiledCache.mu.Unlock()
		}
	}
	return output, true, nil
}

// acquireCompile bounds the memory-heavy compiler process to one per Manager.
// It is deliberately acquired after the compiled-cache lookup: a cache hit
// never waits behind an unrelated graph compilation. The lazy initialization
// keeps directly constructed Managers safe in focused tests.
func (m *Manager) acquireCompile(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.compileMu.Lock()
	if m.compileSlot == nil {
		m.compileSlot = make(chan struct{}, 1)
	}
	slot := m.compileSlot
	m.compileWaiters++
	m.compileMu.Unlock()

	select {
	case slot <- struct{}{}:
	case <-ctx.Done():
		m.compileMu.Lock()
		m.compileWaiters--
		m.compileMu.Unlock()
		return nil, ctx.Err()
	}

	m.compileMu.Lock()
	m.compileWaiters--
	m.activeCompiles++
	if m.activeCompiles > m.maxActiveCompiles {
		m.maxActiveCompiles = m.activeCompiles
	}
	m.compileMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.compileMu.Lock()
			if m.activeCompiles > 0 {
				m.activeCompiles--
			}
			m.compileMu.Unlock()
			<-slot
		})
	}, nil
}

// commonJSService mirrors the native worker resolver's implicit CommonJS
// mode. Package metadata and the .cjs extension are authoritative. Deno does
// not infer CommonJS merely from a `require()` token in a .js file without a
// CommonJS package boundary; those files are intentionally compiled as ESM so
// their native boot error and module semantics are preserved.
func commonJSService(root, entry string) bool {
	if strings.EqualFold(filepath.Ext(entry), ".cjs") {
		return true
	}
	for path := filepath.Dir(entry); ; path = filepath.Dir(path) {
		if raw, err := os.ReadFile(filepath.Join(path, "package.json")); err == nil {
			var object struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &object) == nil && strings.EqualFold(object.Type, "commonjs") {
				return true
			}
			break
		}
		if path == root || filepath.Dir(path) == path {
			break
		}
	}
	return false
}

// Standalone Deno may load an absolute file outside its VFS when the process
// can read that path. Reject that fallback in the resolver itself. Relative
// import-map entries relocate with the compiled VFS, whereas absolute original
// paths would reload a second copy of a runtime module from the host filesystem.
type compiledGraph struct {
	// files are the exact relocated file specifiers used to seal the import map.
	// dependencies are canonical filesystem paths used for content snapshots.
	// Both slices are sorted and duplicate-free.
	files        []string
	dependencies []string
	onlyLocal    bool
}

func sameCompiledGraph(first, second compiledGraph) bool {
	return first.onlyLocal == second.onlyLocal &&
		slices.Equal(first.files, second.files) &&
		slices.Equal(first.dependencies, second.dependencies)
}

func compiledRelativeSpecifier(dir, specifier string) string {
	u, err := url.Parse(specifier)
	if err != nil || u.Scheme != "file" || u.Host != "" {
		return specifier
	}
	rel, err := filepath.Rel(dir, u.Path)
	if err != nil {
		return specifier
	}
	if strings.HasSuffix(u.Path, "/") {
		rel += "/"
	}
	return (&url.URL{Path: "./" + rel, RawQuery: u.RawQuery, Fragment: u.Fragment}).String()
}

func (m *Manager) sealCompiledImports(ctx context.Context, root, dir, entry string, runArgs, environment []string, strict bool) ([]string, error) {
	graph, err := m.sealCompiledGraph(ctx, root, dir, entry, runArgs, environment, strict)
	return graph.dependencies, err
}

func (m *Manager) sealCompiledGraph(ctx context.Context, root, dir, entry string, runArgs, environment []string, strict bool) (compiledGraph, error) {
	path := filepath.Join(dir, "engine-import-map.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return compiledGraph{}, err
	}
	var object struct {
		Imports map[string]any            `json:"imports"`
		Scopes  map[string]map[string]any `json:"scopes"`
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		return compiledGraph{}, err
	}
	convert := func(values map[string]any) map[string]any {
		result := map[string]any{}
		for key, value := range values {
			if s, ok := value.(string); ok {
				value = compiledRelativeSpecifier(dir, s)
			}
			result[compiledRelativeSpecifier(dir, key)] = value
		}
		return result
	}
	object.Imports = convert(object.Imports)
	scopes := map[string]map[string]any{}
	for key, values := range object.Scopes {
		scopes[compiledRelativeSpecifier(dir, key)] = convert(values)
	}
	object.Scopes = scopes
	write := func() error {
		data, e := json.Marshal(object)
		if e != nil {
			return e
		}
		return os.WriteFile(path, data, 0600)
	}
	if err := write(); err != nil {
		return compiledGraph{}, err
	}
	graph, err := m.resolveCompiledGraph(ctx, root, dir, entry, runArgs, environment)
	if err != nil {
		return compiledGraph{}, err
	}
	if strict {
		object.Imports["file:///"] = compiledFileDenyPrefix
	}
	for _, file := range graph.files {
		object.Imports[file] = file
	}
	for _, values := range object.Scopes {
		if strict {
			values["file:///"] = compiledFileDenyPrefix
		}
		for _, file := range graph.files {
			values[file] = file
		}
	}
	return graph, write()
}

// resolveCompiledGraph observes the graph through the import map currently on
// disk and does not rewrite that map. Keeping resolution separate lets callers
// compare the exact graph before and after compilation under the same sealed
// policy. Published service revisions must still be immutable: pre/post
// observations cannot prove the absence of a same-content-set A-B-A edit that
// is restored entirely within the compile window.
func (m *Manager) resolveCompiledGraph(ctx context.Context, root, dir, entry string, runArgs, environment []string) (compiledGraph, error) {
	args := []string{"info", "--json"}
	for _, arg := range runArgs[1 : len(runArgs)-1] {
		if arg == "--no-lock" || arg == "--reload" || arg == "--no-npm" || arg == "--no-remote" || arg == "--unstable-sloppy-imports" || arg == "--unstable-detect-cjs" || strings.HasPrefix(arg, "--config=") || strings.HasPrefix(arg, "--import-map=") || strings.HasPrefix(arg, "--node-modules-dir=") {
			args = append(args, arg)
		}
	}
	roots := []string{m.bootstrap, entry, filepath.Join(m.stateDir, "s3-worker.js")}
	files := map[string]struct{}{}
	dependencies := map[string]struct{}{}
	onlyLocal := true
	for _, source := range roots {
		cmd := exec.CommandContext(ctx, m.Config.Deno, append(append([]string(nil), args...), source)...)
		cmd.Dir, cmd.Env = root, environment
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			cmd.Dir = dir
		}
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		data, err := cmd.Output()
		if err != nil {
			return compiledGraph{}, fmt.Errorf("resolve compiled graph: %w: %s", err, diagnostics.String())
		}
		var graph struct {
			Modules     []struct{ Specifier string }
			NPMPackages map[string]any
		}
		if err := json.Unmarshal(data, &graph); err != nil {
			return compiledGraph{}, err
		}
		if len(graph.NPMPackages) != 0 {
			onlyLocal = false
		}
		for _, module := range graph.Modules {
			if strings.HasPrefix(module.Specifier, "file:///") {
				files[compiledRelativeSpecifier(dir, module.Specifier)] = struct{}{}
				u, err := url.Parse(module.Specifier)
				if err != nil {
					return compiledGraph{}, err
				}
				dependencies[filepath.Clean(u.Path)] = struct{}{}
			} else if !strings.HasPrefix(module.Specifier, "node:") && !strings.HasPrefix(module.Specifier, "data:") {
				onlyLocal = false
			}
		}
	}
	result := compiledGraph{onlyLocal: onlyLocal}
	for file := range files {
		result.files = append(result.files, file)
	}
	for dependency := range dependencies {
		result.dependencies = append(result.dependencies, dependency)
	}
	sort.Strings(result.files)
	sort.Strings(result.dependencies)
	if !onlyLocal {
		result.dependencies = nil
	}
	return result, nil
}
