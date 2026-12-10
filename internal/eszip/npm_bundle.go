package eszip

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type packageJSON struct {
	Name, Version                                        string
	Dependencies, OptionalDependencies, PeerDependencies map[string]string
}

// npmPackageBase returns the package name and the physical managed-cache
// version for a Deno npm package id. Deno keeps peer-resolution context in the
// graph id (for example react-dom@18.3.1_react@18.3.1), while the package
// contents and managed VFS directory remain at react-dom/18.3.1.
func npmPackageBase(id string) (name, version, baseID string, err error) {
	at := strings.IndexByte(id, '@')
	if strings.HasPrefix(id, "@") {
		slash := strings.IndexByte(id, '/')
		if slash < 0 {
			at = -1
		} else if next := strings.IndexByte(id[slash+1:], '@'); next >= 0 {
			at = slash + 1 + next
		} else {
			at = -1
		}
	}
	if at <= 0 || at == len(id)-1 {
		return "", "", "", fmt.Errorf("unsupported npm package ID %q", id)
	}
	name, version = id[:at], id[at+1:]
	if n := strings.IndexByte(version, '_'); n >= 0 {
		version = version[:n]
	}
	if _, err = npmNameParts(name); err != nil {
		return "", "", "", err
	}
	if !vfsComponent(version) {
		return "", "", "", fmt.Errorf("invalid npm version %q", version)
	}
	return name, version, name + "@" + version, nil
}

type npmPackageSource struct {
	folder      string
	packageJSON packageJSON
	copyIndex   int
	workspace   bool
}

// managedDependencyAliases recovers the logical dependency name from the
// symlink that Deno materializes in a managed package's node_modules tree.
// Normally package.json is sufficient, but managed workspace/peer graphs can
// contain a graph edge whose package manifest omits the edge while the VFS
// still records the authoritative link.  Rejecting that edge loses an
// otherwise valid offline ESZIP graph; guessing from the package ID would lose
// npm aliases.  Only direct node_modules links are considered, and every link
// must resolve to the already discovered package directory.
func managedDependencyAliases(root, target string) ([]string, error) {
	nodeModules := filepath.Join(root, "node_modules")
	entries, err := os.ReadDir(nodeModules)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	target = filepath.Clean(target)
	aliases := make([]string, 0, 1)
	seen := map[string]bool{}
	inspect := func(name, full string) error {
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return nil
		}
		resolved, err := filepath.EvalSymlinks(full)
		if err != nil {
			// Broken managed links are ignored by the native packager and do not
			// provide a usable dependency alias.
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil {
			return err
		}
		if filepath.Clean(resolved) == target && !seen[name] {
			seen[name] = true
			aliases = append(aliases, name)
		}
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		full := filepath.Join(nodeModules, name)
		if strings.HasPrefix(name, "@") && entry.IsDir() {
			scoped, err := os.ReadDir(full)
			if err != nil {
				return nil, err
			}
			for _, child := range scoped {
				if err := inspect(name+"/"+child.Name(), filepath.Join(full, child.Name())); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := inspect(name, full); err != nil {
			return nil, err
		}
	}
	return aliases, nil
}

// managedPackageCopyIndex decodes Deno's node_modules/.deno folder suffix.
// The suffix is deliberately parsed only when it is a positive integer; npm
// package names and versions can contain underscores of their own.
func managedPackageCopyIndex(folder string) int {
	underscore := strings.LastIndexByte(folder, '_')
	if underscore < 0 || underscore == len(folder)-1 {
		return 0
	}
	value, err := strconv.Atoi(folder[underscore+1:])
	if err != nil || value <= 0 {
		return 0
	}
	return value
}

func npmArchivePrefix(name, version string, copyIndex int) string {
	if copyIndex == 0 {
		return path.Join("node_modules", "localhost", name, version)
	}
	return path.Join("node_modules", "localhost", name, version+"_"+strconv.Itoa(copyIndex))
}

// discoverNPMPackageSources finds both the registry cache and Deno's managed
// workspace materialization. The latter is authoritative when it exists: it
// contains the copy-indexed directories and dependency symlinks that encode
// peer-resolution context. Registry cache folders are retained as a fallback
// for packages that Deno did not materialize under node_modules/.deno.
func discoverNPMPackageSources(graph moduleGraph, cache, workspace string, ids []string) (map[string]npmPackageSource, error) {
	needed := map[string]bool{}
	for _, info := range graph.NPMPackages {
		needed[info.Name+"@"+info.Version] = true
	}
	candidates := map[string][]npmPackageSource{}
	seen := map[string]bool{}
	add := func(folder string, pkg packageJSON, copyIndex int, workspaceCandidate bool) {
		baseID := pkg.Name + "@" + pkg.Version
		if !needed[baseID] {
			return
		}
		folder, err := filepath.Abs(folder)
		if err != nil {
			return
		}
		folder = filepath.Clean(folder)
		key := baseID + "\x00" + folder
		if seen[key] {
			return
		}
		seen[key] = true
		candidates[baseID] = append(candidates[baseID], npmPackageSource{
			folder: folder, packageJSON: pkg, copyIndex: copyIndex, workspace: workspaceCandidate,
		})
	}
	readPackage := func(p string) (packageJSON, bool, error) {
		data, err := os.ReadFile(p)
		if err != nil {
			return packageJSON{}, false, err
		}
		var pkg packageJSON
		if err := json.Unmarshal(data, &pkg); err != nil || pkg.Name == "" || pkg.Version == "" {
			return packageJSON{}, false, nil
		}
		return pkg, true, nil
	}
	err := filepath.WalkDir(filepath.Join(cache, "npm"), func(p string, d fs.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Name() != "package.json" {
			return nil
		}
		pkg, ok, err := readPackage(p)
		if err != nil || !ok {
			return err
		}
		add(filepath.Dir(p), pkg, 0, false)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if workspace != "" {
		denoRoot := filepath.Join(workspace, "node_modules", ".deno")
		err = filepath.WalkDir(denoRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || d.Name() != "package.json" {
				return nil
			}
			pkg, ok, err := readPackage(p)
			if err != nil || !ok {
				return err
			}
			folder := filepath.Dir(p)
			rel, err := filepath.Rel(denoRoot, folder)
			if err != nil {
				return err
			}
			parts := strings.Split(filepath.ToSlash(rel), "/")
			// A managed package is exactly .deno/<id>/node_modules/<name>
			// (or .deno/<id>/node_modules/@scope/name). Ignore nested
			// dependency package.json files.
			if len(parts) < 3 || parts[1] != "node_modules" || len(parts) > 4 {
				return nil
			}
			add(folder, pkg, managedPackageCopyIndex(parts[0]), true)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	// Reconstruct Deno's per-base copy assignment. NPMOrder comes from the
	// ordered npmPackages object in `deno info --json`; tests that construct a
	// graph directly fall back to the deterministic sorted IDs.
	order := make([]string, 0, len(ids))
	seenIDs := map[string]bool{}
	for _, id := range graph.NPMOrder {
		if _, ok := graph.NPMPackages[id]; ok && !seenIDs[id] {
			order = append(order, id)
			seenIDs[id] = true
		}
	}
	for _, id := range ids {
		if !seenIDs[id] {
			order = append(order, id)
			seenIDs[id] = true
		}
	}
	byBase := map[string][]string{}
	for _, id := range order {
		_, _, baseID, err := npmPackageBase(id)
		if err != nil {
			return nil, err
		}
		byBase[baseID] = append(byBase[baseID], id)
	}
	result := map[string]npmPackageSource{}
	for baseID, graphIDs := range byBase {
		all := candidates[baseID]
		workspaceCandidates := make([]npmPackageSource, 0, len(all))
		for _, candidate := range all {
			if candidate.workspace {
				workspaceCandidates = append(workspaceCandidates, candidate)
			}
		}
		if len(workspaceCandidates) > 0 {
			all = workspaceCandidates
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].copyIndex != all[j].copyIndex {
				return all[i].copyIndex < all[j].copyIndex
			}
			return all[i].folder < all[j].folder
		})
		if len(all) == 0 {
			return nil, fmt.Errorf("npm package is absent from managed cache: %s", graphIDs[0])
		}
		if len(all) < len(graphIDs) {
			return nil, fmt.Errorf("npm package %s has %d graph contexts but only %d materialized folders", baseID, len(graphIDs), len(all))
		}
		for ordinal, id := range graphIDs {
			candidate := all[ordinal]
			if len(workspaceCandidates) > 0 && candidate.copyIndex != ordinal {
				return nil, fmt.Errorf("npm package %s copy index %d is missing for graph context %s", baseID, ordinal, id)
			}
			result[id] = candidate
		}
	}
	return result, nil
}

func (a *Archive) bundleNPM(graph moduleGraph, cache, workspace string) (*VFS, error) {
	if len(graph.NPMPackages) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(graph.NPMPackages))
	indexes := map[string]uint32{}
	for id := range graph.NPMPackages {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		indexes[id] = uint32(i)
	}
	sources, err := discoverNPMPackageSources(graph, cache, workspace, ids)
	if err != nil {
		return nil, err
	}
	vfs := &VFS{Root: "node_modules", Directories: []string{"node_modules", "node_modules/localhost"}}
	// Native VfsBuilder canonicalizes symlink targets before serializing them.
	// Keep a physical-to-archive index so package-internal links and links to a
	// dependency package resolve to the same flattened localhost path. The
	// index is built from every graph package before walking any one package;
	// otherwise a link to a package sorted later would be treated as external.
	type physicalPackage struct {
		root   string
		prefix string
	}
	physicalPackages := make([]physicalPackage, 0, len(sources))
	archiveOrdinals := map[string]int{}
	archiveCounts := map[string]int{}
	for _, id := range ids {
		_, _, baseID, err := npmPackageBase(id)
		if err != nil {
			return nil, err
		}
		archiveOrdinals[id] = archiveCounts[baseID]
		archiveCounts[baseID]++
	}
	archivePrefix := func(id string) string {
		name, version, _, _ := npmPackageBase(id)
		return npmArchivePrefix(name, version, archiveOrdinals[id])
	}
	for id, source := range sources {
		root := filepath.Clean(source.folder)
		physicalPackages = append(physicalPackages, physicalPackage{
			root: root, prefix: archivePrefix(id),
		})
	}
	// Prefer the deepest package root when a managed cache nests one package
	// below another package's node_modules directory.
	sort.Slice(physicalPackages, func(i, j int) bool {
		return len(physicalPackages[i].root) > len(physicalPackages[j].root)
	})
	logicalTarget := func(target string) (string, bool) {
		clean := filepath.Clean(target)
		for _, pkg := range physicalPackages {
			rel, err := filepath.Rel(pkg.root, clean)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				continue
			}
			if rel == "." {
				return pkg.prefix, true
			}
			return path.Join(pkg.prefix, filepath.ToSlash(rel)), true
		}
		return "", false
	}
	var snapshot bytes.Buffer
	write32 := func(value int) { binary.Write(&snapshot, binary.BigEndian, uint32(value)) }
	writeString := func(value string) { write32(len(value)); snapshot.WriteString(value) }
	var total uint64
	for _, id := range ids {
		info := graph.NPMPackages[id]
		name, version, _, err := npmPackageBase(id)
		if err != nil {
			return nil, err
		}
		if info.Name != name || info.Version != version {
			return nil, fmt.Errorf("npm graph/package ID mismatch: %s (%s@%s)", id, info.Name, info.Version)
		}
		source, ok := sources[id]
		if !ok {
			return nil, fmt.Errorf("npm package is absent from managed cache: %s", id)
		}
		folder := source.folder
		prefix := archivePrefix(id)
		err = filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(folder, p)
			if err != nil {
				return err
			}
			archivePath := path.Join(prefix, filepath.ToSlash(rel))
			if d.IsDir() {
				vfs.Directories = append(vfs.Directories, archivePath)
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				// The native builder resolves the link before recording its
				// destination. Broken links are ignored. A target inside the
				// archived package set remains a VFS link; a regular file
				// outside that set is copied into the link path, matching the
				// native fallback for an external file target.
				target, resolveErr := filepath.EvalSymlinks(p)
				if resolveErr != nil {
					return nil
				}
				if logical, ok := logicalTarget(target); ok {
					if logical != archivePath {
						vfs.Links = append(vfs.Links, VFSLink{Path: archivePath, Target: logical})
					}
					return nil
				}
				stat, statErr := os.Stat(target)
				if statErr != nil || !stat.Mode().IsRegular() {
					return nil
				}
				data, readErr := os.ReadFile(target)
				if readErr != nil {
					return readErr
				}
				if uint64(len(data)) > MaxSize-total {
					return fmt.Errorf("npm VFS exceeds ESZIP size limit")
				}
				key := fmt.Sprintf("vfs://%d", len(vfs.Files))
				vfs.Files = append(vfs.Files, VFSFile{Path: archivePath, Key: key, Offset: total, Size: uint64(len(data))})
				total += uint64(len(data))
				a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3, Source: data})
				return nil
			}
			stat, err := d.Info()
			if err != nil {
				return err
			}
			if !stat.Mode().IsRegular() {
				return fmt.Errorf("unsupported npm file type: %s", archivePath)
			}
			if stat.Size() < 0 || uint64(stat.Size()) > MaxSize-total {
				return fmt.Errorf("npm VFS exceeds ESZIP size limit")
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			key := fmt.Sprintf("vfs://%d", len(vfs.Files))
			vfs.Files = append(vfs.Files, VFSFile{Path: archivePath, Key: key, Offset: total, Size: uint64(len(data))})
			total += uint64(len(data))
			a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3, Source: data})
			return nil
		})
		if err != nil {
			return nil, err
		}
		deps := map[string]uint32{}
		requirements := map[string]string{}
		for name, value := range source.packageJSON.Dependencies {
			requirements[name] = value
		}
		for name, value := range source.packageJSON.OptionalDependencies {
			requirements[name] = value
		}
		for name, value := range source.packageJSON.PeerDependencies {
			requirements[name] = value
		}
		for _, depID := range info.Dependencies {
			dep, ok := graph.NPMPackages[depID]
			if !ok {
				return nil, fmt.Errorf("missing npm graph dependency %s", depID)
			}
			matched := false
			for name, requirement := range requirements {
				actual := name
				if strings.HasPrefix(requirement, "npm:") {
					actual, _ = npmRequest(strings.TrimPrefix(requirement, "npm:"))
				}
				if actual != dep.Name {
					continue
				}
				if _, ok := deps[name]; ok {
					return nil, fmt.Errorf("ambiguous npm dependency alias %s in %s", name, id)
				}
				deps[name] = indexes[depID]
				matched = true
			}
			if !matched {
				aliases, err := managedDependencyAliases(source.folder, sources[depID].folder)
				if err != nil {
					return nil, fmt.Errorf("inspect npm dependency links for %s in %s: %w", depID, id, err)
				}
				for _, name := range aliases {
					if _, exists := deps[name]; exists {
						return nil, fmt.Errorf("ambiguous npm dependency alias %s in %s", name, id)
					}
					deps[name] = indexes[depID]
					matched = true
				}
			}
			if !matched {
				return nil, fmt.Errorf("npm dependency metadata is missing for %s in %s", depID, id)
			}
		}
		writeString(id)
		write32(len(deps))
		names := make([]string, 0, len(deps))
		for name := range deps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			writeString(name)
			write32(int(deps[name]))
		}
	}
	a.NPMSnapshot = snapshot.Bytes()
	a.NPMRoots = map[string]uint32{}
	for _, module := range graph.Modules {
		for _, dep := range module.Dependencies {
			if dep.NPMPackage == "" || !strings.HasPrefix(dep.Specifier, "npm:") {
				continue
			}
			_, req := npmRequest(strings.TrimPrefix(dep.Specifier, "npm:"))
			index, ok := indexes[dep.NPMPackage]
			if !ok {
				return nil, fmt.Errorf("missing npm graph root")
			}
			a.NPMRoots[req] = index
		}
	}
	if len(a.NPMRoots) == 0 {
		return nil, fmt.Errorf("npm graph roots could not be represented")
	}
	return vfs, nil
}

// Return package name and request without an optional exported subpath.
func npmRequest(value string) (string, string) {
	value = strings.TrimPrefix(value, "/")
	start := 0
	if strings.HasPrefix(value, "@") {
		if n := strings.IndexByte(value, '/'); n >= 0 {
			start = n + 1
		}
	}
	if n := strings.IndexByte(value[start:], '/'); n >= 0 {
		value = value[:start+n]
	}
	at := strings.LastIndexByte(value, '@')
	if at <= 0 {
		return value, value + "@*"
	}
	return value[:at], value
}
