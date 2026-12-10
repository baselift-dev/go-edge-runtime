package runtime

import (
	"encoding/json"
	"os"
	"testing"
)

func TestTmpConfigPreservesUint64Quota(t *testing.T) {
	var options WorkerOptions
	if err := json.Unmarshal([]byte(`{"tmpFsConfig":{"quota":18446744073709551615,"randomLen":12}}`), &options); err != nil {
		t.Fatal(err)
	}
	quota, ok := tmpUnsigned(options.TmpFSConfig["quota"])
	if !ok || quota != ^uint64(0) {
		t.Fatalf("quota rounded: %v", options.TmpFSConfig)
	}
	path, err := workerTmp(t.TempDir(), options.TmpFSConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerAcceptsExactUint64TemporaryQuota(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{await Deno.writeTextFile("/tmp/quota-check", "ok");return new Response(await Deno.readTextFile("/tmp/quota-check"))});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: TmpFSConfig{"quota": json.Number("18446744073709551615")}})
	response := invokeTest(t, m, w)
	if response.Code != 200 || response.Body.String() != "ok" {
		t.Fatalf("large temporary quota: %d %s", response.Code, response.Body.String())
	}
}

func TestTemporaryQuotaIgnoresPublicBigIntReplacement(t *testing.T) {
	m, root := fixtureManager(t, `
 globalThis.BigInt = () => 0n;
 Deno.serve(async()=>{
  await Deno.writeTextFile("/tmp/a", "123");
  let blocked=false;
  try { await Deno.writeTextFile("/tmp/b", "4") } catch(error) { blocked=error.message.includes("filesystem quota exceeded") }
  return Response.json({blocked});
 });`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: TmpFSConfig{"quota": json.Number("3")}})
	response := invokeTest(t, m, w)
	if response.Code != 200 || response.Body.String() != `{"blocked":true}` {
		t.Fatalf("temporary quota bypass: %d %s", response.Code, response.Body.String())
	}
}

func TestWorkerAcceptsNullTemporaryQuota(t *testing.T) {
	m, root := fixtureManager(t, `Deno.serve(async()=>{await Deno.writeTextFile("/tmp/null-quota", "ok");return new Response(await Deno.readTextFile("/tmp/null-quota"))});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, TmpFSConfig: TmpFSConfig{"quota": nil}})
	response := invokeTest(t, m, w)
	if response.Code != 200 || response.Body.String() != "ok" {
		t.Fatalf("null temporary quota: %d %s", response.Code, response.Body.String())
	}
}
