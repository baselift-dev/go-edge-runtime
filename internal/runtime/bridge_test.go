package runtime

import (
	"os"
	"testing"
)

func TestPrivateTransportIgnoresPublicBuiltinOverrides(t *testing.T) {
	source, err := os.ReadFile("../../integration/functions/bridge-isolation/index.ts")
	if err != nil {
		t.Fatal(err)
	}
	m, root := fixtureManager(t, string(source), 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root})
	r := invokeTest(t, m, w)
	want := `{"stringify":false,"toJSON":false,"encode":false,"headers":false,"request":false,"weakMap":false,"arrayIterator":false}`
	if r.Code != 200 || r.Body.String() != want {
		t.Fatalf("private transport exposure flags: %d %s", r.Code, r.Body.String())
	}
}
