package eszip

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNPMPackageBasePeerContext(t *testing.T) {
	cases := map[string]struct {
		name, version, base string
	}{
		"plain":       {"ms", "2.1.3", "ms@2.1.3"},
		"peer":        {"react-dom", "18.3.1", "react-dom@18.3.1"},
		"scoped":      {"@scope/pkg", "1.2.3", "@scope/pkg@1.2.3"},
		"scoped-peer": {"@scope/pkg", "1.2.3", "@scope/pkg@1.2.3"},
	}
	ids := map[string]string{
		"plain":       "ms@2.1.3",
		"peer":        "react-dom@18.3.1_react@18.3.1",
		"scoped":      "@scope/pkg@1.2.3",
		"scoped-peer": "@scope/pkg@1.2.3_react@18.3.1",
	}
	for name, want := range cases {
		gotName, gotVersion, gotBase, err := npmPackageBase(ids[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if gotName != want.name || gotVersion != want.version || gotBase != want.base {
			t.Fatalf("%s: got %q %q %q, want %q %q %q", name, gotName, gotVersion, gotBase, want.name, want.version, want.base)
		}
	}
}

func TestBundleNPMPeerContextUsesManagedBaseVersion(t *testing.T) {
	workspace := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	writePackage := func(id, name, version string, packageJSON map[string]any) string {
		dir := filepath.Join(workspace, "node_modules", ".deno", id, "node_modules", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(packageJSON)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte("export default "+name+";"), 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	writePackage("react@18.3.1", "react", "18.3.1", map[string]any{"name": "react", "version": "18.3.1"})
	writePackage("react-dom@18.3.1", "react-dom", "18.3.1", map[string]any{
		"name": "react-dom", "version": "18.3.1",
		"peerDependencies": map[string]string{"react": "^18.3.1"},
	})
	graph := moduleGraph{
		NPMPackages: map[string]struct {
			Name, Version, RegistryURL string
			Dependencies               []string
		}{
			"react-dom@18.3.1_react@18.3.1": {Name: "react-dom", Version: "18.3.1", Dependencies: []string{"react@18.3.1"}},
			"react@18.3.1":                  {Name: "react", Version: "18.3.1"},
		},
	}
	graph.Modules = make([]struct {
		Specifier, Local, MediaType, Kind, Error, NPMPackage string
		Dependencies                                         []struct{ Specifier, NPMPackage string }
	}, 1)
	graph.Modules[0].Dependencies = []struct{ Specifier, NPMPackage string }{{Specifier: "npm:react-dom@18.3.1", NPMPackage: "react-dom@18.3.1_react@18.3.1"}}
	a := &Archive{}
	vfs, err := a.bundleNPM(graph, cache, workspace)
	if err != nil {
		t.Fatal(err)
	}
	if len(vfs.Files) != 4 || len(vfs.Directories) < 4 {
		t.Fatalf("unexpected peer VFS: files=%d dirs=%d", len(vfs.Files), len(vfs.Directories))
	}
	for _, file := range vfs.Files {
		if strings.Contains(file.Path, "_react@") {
			t.Fatalf("peer context leaked into VFS path: %s", file.Path)
		}
	}
	packages, err := a.NPMPackages()
	if err != nil || len(packages) != 2 {
		t.Fatalf("peer snapshot: %v %v", packages, err)
	}
	var foundPeer bool
	for _, p := range packages {
		if p.ID == "react-dom@18.3.1_react@18.3.1" {
			_, foundPeer = p.Dependencies["react"]
		}
	}
	if !foundPeer {
		t.Fatal("peer dependency link missing from snapshot")
	}
	entry := "file:///index.ts"
	a.Modules = append(a.Modules, Module{Specifier: entry, Source: []byte("import 'npm:react-dom@18.3.1';")}, Module{Specifier: VersionKey, Kind: 3, Source: []byte("2.0")})
	metadata, err := metadataWithVFS(entry, vfs)
	if err != nil {
		t.Fatal(err)
	}
	a.Modules = append(a.Modules, Module{Specifier: MetadataKey, Kind: 3, Source: metadata})
	destination := filepath.Join(t.TempDir(), "extracted")
	if _, err := a.Extract(destination, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(destination, "node_modules", "localhost", "react-dom", "18.3.1", "package.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(destination, "node_modules", "go-edge-npm-0")); err != nil {
		t.Fatal(err)
	}
}

func TestBundleNPMMultiplePeerContextsUseCopyIndexedFolders(t *testing.T) {
	workspace := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	writePackage := func(folderID, name, version string, manifest map[string]any, source string) {
		dir := filepath.Join(workspace, "node_modules", ".deno", folderID, "node_modules", filepath.FromSlash(name))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePackage("package-peer@4.0.0", "package-peer", "4.0.0", map[string]any{
		"name": "package-peer", "version": "4.0.0",
	}, `export default "peer4";`)
	writePackage("package-peer@5.0.0", "package-peer", "5.0.0", map[string]any{
		"name": "package-peer", "version": "5.0.0",
	}, `export default "peer5";`)
	for _, context := range []struct {
		folder, peer, marker string
	}{
		{"package-dep@3.0.0", "4.0.0", "dep4"},
		{"package-dep@3.0.0_1", "5.0.0", "dep5"},
	} {
		writePackage(context.folder, "package-dep", "3.0.0", map[string]any{
			"name": "package-dep", "version": "3.0.0",
			"peerDependencies": map[string]string{"package-peer": "*"},
		}, `import peer from "package-peer"; export default "`+context.marker+`-"+peer;`)
	}
	writePackage("package-a@1.0.0", "package-a", "1.0.0", map[string]any{
		"name": "package-a", "version": "1.0.0",
		"dependencies": map[string]string{"package-dep": "3.0.0", "package-peer": "4.0.0"},
	}, `import dep from "package-dep"; import peer from "package-peer"; export default "a:"+dep+":"+peer;`)
	writePackage("package-b@2.0.0", "package-b", "2.0.0", map[string]any{
		"name": "package-b", "version": "2.0.0",
		"dependencies": map[string]string{"package-dep": "3.0.0", "package-peer": "5.0.0"},
	}, `import dep from "package-dep"; import peer from "package-peer"; export default "b:"+dep+":"+peer;`)
	graph := moduleGraph{
		NPMOrder: []string{
			"package-a@1.0.0_package-peer@4.0.0",
			"package-b@2.0.0_package-peer@5.0.0",
			"package-dep@3.0.0_package-peer@4.0.0",
			"package-dep@3.0.0_package-peer@5.0.0",
			"package-peer@4.0.0",
			"package-peer@5.0.0",
		},
		NPMPackages: map[string]struct {
			Name, Version, RegistryURL string
			Dependencies               []string
		}{
			"package-a@1.0.0_package-peer@4.0.0": {Name: "package-a", Version: "1.0.0", Dependencies: []string{
				"package-dep@3.0.0_package-peer@4.0.0", "package-peer@4.0.0",
			}},
			"package-b@2.0.0_package-peer@5.0.0": {Name: "package-b", Version: "2.0.0", Dependencies: []string{
				"package-dep@3.0.0_package-peer@5.0.0", "package-peer@5.0.0",
			}},
			"package-dep@3.0.0_package-peer@4.0.0": {Name: "package-dep", Version: "3.0.0", Dependencies: []string{"package-peer@4.0.0"}},
			"package-dep@3.0.0_package-peer@5.0.0": {Name: "package-dep", Version: "3.0.0", Dependencies: []string{"package-peer@5.0.0"}},
			"package-peer@4.0.0":                   {Name: "package-peer", Version: "4.0.0"},
			"package-peer@5.0.0":                   {Name: "package-peer", Version: "5.0.0"},
		},
	}
	graph.Modules = make([]struct {
		Specifier, Local, MediaType, Kind, Error, NPMPackage string
		Dependencies                                         []struct{ Specifier, NPMPackage string }
	}, 1)
	graph.Modules[0].Dependencies = []struct{ Specifier, NPMPackage string }{
		{Specifier: "npm:package-a@1", NPMPackage: "package-a@1.0.0_package-peer@4.0.0"},
		{Specifier: "npm:package-b@2", NPMPackage: "package-b@2.0.0_package-peer@5.0.0"},
	}
	a := &Archive{}
	vfs, err := a.bundleNPM(graph, cache, workspace)
	if err != nil {
		t.Fatal(err)
	}
	var depVersions []string
	for _, file := range vfs.Files {
		if strings.HasPrefix(file.Path, "node_modules/localhost/package-dep/") && strings.HasSuffix(file.Path, "/package.json") {
			depVersions = append(depVersions, file.Path)
		}
	}
	if len(depVersions) != 2 || !strings.Contains(strings.Join(depVersions, "\n"), "/3.0.0/package.json") || !strings.Contains(strings.Join(depVersions, "\n"), "/3.0.0_1/package.json") {
		t.Fatalf("copy-indexed package paths = %v", depVersions)
	}
	entry := "file:///index.ts"
	a.Modules = append(a.Modules,
		Module{Specifier: entry, Source: []byte(`import a from "npm:package-a@1"; import b from "npm:package-b@2"; console.log(a+"|"+b);`)},
		Module{Specifier: VersionKey, Kind: 3, Source: []byte("2.0")},
	)
	metadata, err := metadataWithVFS(entry, vfs)
	if err != nil {
		t.Fatal(err)
	}
	a.Modules = append(a.Modules, Module{Specifier: MetadataKey, Kind: 3, Source: metadata})
	destination := filepath.Join(t.TempDir(), "extracted")
	if _, err := a.Extract(destination, ""); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"node_modules/localhost/package-dep/3.0.0/package.json",
		"node_modules/localhost/package-dep/3.0.0_1/package.json",
	} {
		if _, err := os.Stat(filepath.Join(destination, filepath.FromSlash(want))); err != nil {
			t.Fatal(want, err)
		}
	}
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required for offline peer-context execution")
	}
	cmd := exec.Command(deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(destination, "deno.json"), filepath.Join(destination, "index.ts"))
	cmd.Env = bundleEnvironment(t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "a:dep4-peer4:peer4|b:dep5-peer5:peer5" {
		t.Fatalf("offline peer-context execution: %v\n%s", err, out)
	}
}

func TestBundleNPMRecoversDependencyAliasFromManagedLink(t *testing.T) {
	workspace := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	writePackage := func(folderID, name, version, manifest, source string) string {
		dir := filepath.Join(workspace, "node_modules", ".deno", folderID, "node_modules", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dep := writePackage("dep@1.0.0", "dep", "1.0.0", `{"name":"dep","version":"1.0.0"}`, `export default "dep";`)
	app := writePackage("app@1.0.0", "app", "1.0.0", `{"name":"app","version":"1.0.0"}`, `import value from "dep"; export default value;`)
	linkRoot := filepath.Join(app, "node_modules")
	if err := os.MkdirAll(linkRoot, 0700); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(linkRoot, dep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, filepath.Join(linkRoot, "dep")); err != nil {
		t.Fatal(err)
	}

	graph := moduleGraph{
		NPMOrder: []string{"app@1.0.0", "dep@1.0.0"},
		NPMPackages: map[string]struct {
			Name, Version, RegistryURL string
			Dependencies               []string
		}{
			"app@1.0.0": {Name: "app", Version: "1.0.0", Dependencies: []string{"dep@1.0.0"}},
			"dep@1.0.0": {Name: "dep", Version: "1.0.0"},
		},
	}
	graph.Modules = make([]struct {
		Specifier, Local, MediaType, Kind, Error, NPMPackage string
		Dependencies                                         []struct{ Specifier, NPMPackage string }
	}, 1)
	graph.Modules[0].Dependencies = []struct{ Specifier, NPMPackage string }{{Specifier: "npm:app@1", NPMPackage: "app@1.0.0"}}
	a := &Archive{}
	if _, err := a.bundleNPM(graph, cache, workspace); err != nil {
		t.Fatal(err)
	}
	packages, err := a.NPMPackages()
	if err != nil {
		t.Fatal(err)
	}
	for _, packageInfo := range packages {
		if packageInfo.ID == "app@1.0.0" {
			if _, ok := packageInfo.Dependencies["dep"]; !ok {
				t.Fatalf("managed link alias missing: %+v", packageInfo.Dependencies)
			}
			return
		}
	}
	t.Fatal("app package missing from npm snapshot")
}

func TestBundleNPMCanonicalizesPackageSymlinks(t *testing.T) {
	workspace := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	folder := filepath.Join(workspace, "node_modules", ".deno", "link-package@1.0.0", "node_modules", "link-package")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"name":"link-package","version":"1.0.0"}`)
	if err := os.WriteFile(filepath.Join(folder, "package.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "target.txt"), []byte("linked"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.txt", filepath.Join(folder, "link.txt")); err != nil {
		t.Fatal(err)
	}
	graph := moduleGraph{
		NPMPackages: map[string]struct {
			Name, Version, RegistryURL string
			Dependencies               []string
		}{"link-package@1.0.0": {Name: "link-package", Version: "1.0.0"}},
	}
	graph.Modules = make([]struct {
		Specifier, Local, MediaType, Kind, Error, NPMPackage string
		Dependencies                                         []struct{ Specifier, NPMPackage string }
	}, 1)
	graph.Modules[0].Dependencies = []struct{ Specifier, NPMPackage string }{{Specifier: "npm:link-package@1.0.0", NPMPackage: "link-package@1.0.0"}}
	a := &Archive{}
	vfs, err := a.bundleNPM(graph, cache, workspace)
	if err != nil {
		t.Fatal(err)
	}
	if len(vfs.Links) != 1 || vfs.Links[0].Path != "node_modules/localhost/link-package/1.0.0/link.txt" || vfs.Links[0].Target != "node_modules/localhost/link-package/1.0.0/target.txt" {
		t.Fatalf("unexpected package links: %+v", vfs.Links)
	}
	entry := "file:///index.ts"
	a.Modules = append(a.Modules, Module{Specifier: entry, Source: []byte("import 'npm:link-package@1.0.0';")}, Module{Specifier: VersionKey, Kind: 3, Source: []byte("2.0")})
	metadata, err := metadataWithVFS(entry, vfs)
	if err != nil {
		t.Fatal(err)
	}
	a.Modules = append(a.Modules, Module{Specifier: MetadataKey, Kind: 3, Source: metadata})
	destination := filepath.Join(t.TempDir(), "extracted")
	if _, err := a.Extract(destination, ""); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(destination, "node_modules", "localhost", "link-package", "1.0.0", "link.txt")
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(link); err != nil || string(got) != "linked" {
		t.Fatalf("extracted link target=%q read=%q err=%v", target, got, err)
	}
}

func nativeNPM(t *testing.T) *Archive {
	t.Helper()
	data, err := os.ReadFile("testdata/native-npm.eszip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func TestNativeNPMOfflineAndRoundTrip(t *testing.T) {
	a := nativeNPM(t)
	if !reflect.DeepEqual(a.NPMRoots, map[string]uint32{"ms@2.1.3": 0}) {
		t.Fatal(a.NPMRoots)
	}
	packages, err := a.NPMPackages()
	if err != nil || len(packages) != 1 || packages[0].ID != "ms@2.1.3" {
		t.Fatalf("packages %v %v", packages, err)
	}
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a, err = Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	v, err := a.VirtualFileSystem()
	if err != nil || len(v.Files) != 4 {
		t.Fatalf("VFS %v %v", v, err)
	}
	root := filepath.Join(t.TempDir(), "extracted")
	if _, err := a.Extract(root, ""); err != nil {
		t.Fatal(err)
	}
	deno := os.Getenv("TEST_DENO_BIN")
	if deno == "" {
		t.Skip("TEST_DENO_BIN required for offline engine execution")
	}
	entry := filepath.Join(root, "probe.ts")
	if err := os.WriteFile(entry, []byte(`import ms from "npm:ms@2.1.3"; console.log(ms("2h"));`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(deno, "run", "--no-check", "--no-remote", "--cached-only", "--config", filepath.Join(root, "deno.json"), entry)
	cmd.Env = bundleEnvironment(t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "7200000" {
		t.Fatalf("offline npm: %v\n%s", err, out)
	}
}
func TestRejectInvalidNPMIndexesAndVFSPointers(t *testing.T) {
	a := nativeNPM(t)
	a.NPMRoots["ms@2.1.3"] = 2
	if _, err := a.Marshal(); err == nil {
		t.Fatal("invalid package index accepted")
	}
	a = nativeNPM(t)
	for i := range a.Modules {
		if a.Modules[i].Specifier == MetadataKey {
			data := a.Modules[i].Source
			base := len(data) - 120
			binary.LittleEndian.PutUint32(data[base+64:], 0x7fffffff)
		}
	}
	root := filepath.Join(t.TempDir(), "extracted")
	if _, err := a.Extract(root, ""); err == nil {
		t.Fatal("out-of-bounds VFS pointer accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "node_modules")); !os.IsNotExist(err) {
		t.Fatal("VFS written before validation")
	}
}

func TestVFSMetadataEmptyVectorsAreAligned(t *testing.T) {
	for n := 1; n <= 32; n++ {
		a := nativeNPM(t)
		vfs, err := a.VirtualFileSystem()
		if err != nil {
			t.Fatal(err)
		}
		data, err := metadataWithVFS(strings.Repeat("x", n), vfs)
		if err != nil {
			t.Fatal(err)
		}
		for i := range a.Modules {
			if a.Modules[i].Specifier == MetadataKey {
				a.Modules[i].Source = data
			}
		}
		if _, err := a.VirtualFileSystem(); err != nil {
			t.Fatalf("entry length %d: %v", n, err)
		}
	}
}
