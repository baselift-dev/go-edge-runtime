package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/eszip"
)

const staticBundleResponse = `{"relative":"Bundled static resource\n","absolute":"Bundled static resource\n","fetched":"Bundled static resource\n","binary":[0,1,2,127,128,255],"source":"NotFound"}`

func TestNativeStaticBundleRunsWithoutSource(t *testing.T) {
	m, _ := fixtureManager(t, "", 2)
	data, err := os.ReadFile("../eszip/testdata/native-static.eszip")
	if err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: filepath.Join(t.TempDir(), "source-does-not-exist"), MaybeEszip: data})
	if r := invokeTest(t, m, w); r.Code != 200 || r.Body.String() != staticBundleResponse {
		t.Fatalf("native static ESZIP: %d %s", r.Code, r.Body.String())
	}
}

func TestGoStaticBundleSnapshotsSurviveSourceRemoval(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{const relative=await Deno.readTextFile("asset.txt"),absolute=await Deno.readTextFile(new URL("asset.txt",import.meta.url)),fetched=await(await fetch(new URL("asset.txt",import.meta.url))).text(),binary=[...await Deno.readFile("nested/data.bin")];let source;try{await Deno.readTextFile(new URL("index.ts",import.meta.url));source="allowed"}catch(e){source=e.name}return Response.json({relative,absolute,fetched,binary,source})});`, 2)
	if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "asset.txt"), []byte("Bundled static resource\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "data.bin"), []byte{0, 1, 2, 127, 128, 255}, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := eszip.Bundle(ctx, eszip.BundleOptions{Deno: os.Getenv("TEST_DENO_BIN"), Entrypoint: filepath.Join(root, "index.ts"), StaticPatterns: []string{filepath.Join(root, "**", "*.txt"), filepath.Join(root, "**", "*.bin")}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, MaybeEszip: data})
	if r := invokeTest(t, m, w); r.Code != 200 || r.Body.String() != staticBundleResponse {
		t.Fatalf("Go static ESZIP: %d %s", r.Code, r.Body.String())
	}
}
