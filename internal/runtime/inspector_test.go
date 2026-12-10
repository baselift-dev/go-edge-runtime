package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInspectorArchiveMutationRejected(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("test manifest is linux amd64")
	}
	if os.Getenv("GO_EDGE_TEST_REQUIRE_ENGINE_PINS") == "1" && (!validBuiltDigest(builtInspectorArchiveSHA256) || !validBuiltDigest(builtInspectorCLISHA256)) {
		t.Fatal("formal Go test binary was not linked with engine archive and CLI pins")
	}
	cache := t.TempDir()
	t.Setenv("DENO_COMPILE_CACHE", cache)
	directory := filepath.Join(cache, "dl", "release", "v2.1.4")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(directory, "denort-x86_64-unknown-linux-gnu.zip")
	data := []byte("synthetic archive for host manifest validation")
	digest := sha256.Sum256(data)
	cli := filepath.Join(cache, "deno")
	cliData := []byte("synthetic cli for host manifest validation")
	cliDigest := sha256.Sum256(cliData)
	previousArchive, previousCLI := builtInspectorArchiveSHA256, builtInspectorCLISHA256
	builtInspectorArchiveSHA256 = hex.EncodeToString(digest[:])
	builtInspectorCLISHA256 = hex.EncodeToString(cliDigest[:])
	defer func() { builtInspectorArchiveSHA256, builtInspectorCLISHA256 = previousArchive, previousCLI }()
	manifestValue := map[string]any{"schema": 1, "engine": "deno", "version": "2.1.4", "target": "x86_64-unknown-linux-gnu", "archive": filepath.Base(archive), "archive_sha256": hex.EncodeToString(digest[:]), "deno_cli_sha256": hex.EncodeToString(cliDigest[:]), "capabilities": []string{"standalone-inspector-v5", "main-inspector-ephemeral-v1"}}
	manifest, _ := json.Marshal(manifestValue)
	for path, contents := range map[string][]byte{archive: data, cli: cliData, filepath.Join(directory, "go-edge-engine.json"): manifest} {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	builtInspectorArchiveSHA256 = ""
	if err := verifyInspectorEngine(); err == nil || !strings.Contains(err.Error(), "not embedded") {
		t.Fatalf("empty built-in engine checksum accepted: %v", err)
	}
	builtInspectorArchiveSHA256 = hex.EncodeToString(digest[:])
	if err := verifyInspectorEngine(); err != nil {
		t.Fatal(err)
	}
	builtInspectorCLISHA256 = ""
	if _, err := verifiedEngineCLI(); err == nil || !strings.Contains(err.Error(), "not embedded") {
		t.Fatalf("empty built-in CLI checksum accepted: %v", err)
	}
	builtInspectorCLISHA256 = hex.EncodeToString(cliDigest[:])
	if path, err := verifiedEngineCLI(); err != nil || path != cli {
		t.Fatalf("valid built-in CLI checksum rejected: %s %v", path, err)
	}
	changedCLI := []byte("substituted cli")
	changedCLIDigest := sha256.Sum256(changedCLI)
	manifestValue["deno_cli_sha256"] = hex.EncodeToString(changedCLIDigest[:])
	manifest, _ = json.Marshal(manifestValue)
	if err := os.WriteFile(cli, changedCLI, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "go-edge-engine.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifiedEngineCLI(); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("self-signed CLI substitution accepted: %v", err)
	}
	manifestValue["deno_cli_sha256"] = hex.EncodeToString(cliDigest[:])
	manifest, _ = json.Marshal(manifestValue)
	if err := os.WriteFile(cli, cliData, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "go-edge-engine.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("changed archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyInspectorEngine(); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("mutated engine accepted: %v", err)
	}
	changed, _ := os.ReadFile(archive)
	changedDigest := sha256.Sum256(changed)
	manifestValue["archive_sha256"] = hex.EncodeToString(changedDigest[:])
	manifest, _ = json.Marshal(manifestValue)
	if err := os.WriteFile(filepath.Join(directory, "go-edge-engine.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyInspectorEngine(); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("self-signed manifest and archive substitution accepted: %v", err)
	}
	if err := os.WriteFile(archive, data, 0600); err != nil {
		t.Fatal(err)
	}
	manifestValue["archive_sha256"] = hex.EncodeToString(digest[:])
	for _, legacy := range []string{"standalone-inspector-v4", "standalone-inspector-v3"} {
		manifestValue["capabilities"] = []string{legacy}
		manifest, _ = json.Marshal(manifestValue)
		if err := os.WriteFile(filepath.Join(directory, "go-edge-engine.json"), manifest, 0600); err != nil {
			t.Fatal(err)
		}
		if err := verifyInspectorEngine(); err == nil || !strings.Contains(err.Error(), "does not provide standalone-inspector-v5") {
			t.Fatalf("legacy engine capability %s accepted: %v", legacy, err)
		}
	}
}

func TestInspectorRegistrationUsesOnlyFirstEngineStderr(t *testing.T) {
	m := &Manager{Config: Config{EventWorker: "capture"}, events: newEventQueue()}
	target := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	w := &Worker{Kind: "user", inspector: target}
	marker := "GO_EDGE_INSPECTOR_MAIN file:///compiled/bootstrap.js\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR 127.0.0.1:12345\n"
	m.readOutput(w, strings.NewReader(marker), true)
	m.readOutput(w, strings.NewReader(marker), false)
	if target.address != "" || target.bootstrapURL != "" || target.protocolV5 {
		t.Fatal("application stdout or stderr claimed an inspector handshake")
	}
	target.readControl(strings.NewReader(""))
	if !target.protocolRejected {
		t.Fatal("stock no-marker engine control EOF was accepted")
	}
	select {
	case <-target.registered:
		t.Fatal("malicious stderr plus empty control socket registered")
	default:
	}

	valid := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	valid.readControl(strings.NewReader(marker))
	if valid.address != "127.0.0.1:12345" || valid.bootstrapURL != "file:///compiled/bootstrap.js" || !valid.protocolV5 || valid.protocolRejected || !valid.controlEOF {
		t.Fatalf("valid engine control transcript rejected: %+v", valid)
	}
	select {
	case <-valid.registered:
	default:
		t.Fatal("valid transcript did not register after EOF")
	}

	nonLoopback := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	nonLoopback.readControl(strings.NewReader("GO_EDGE_INSPECTOR_MAIN file:///compiled/bootstrap.js\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR 192.0.2.1:12345\n"))
	if !nonLoopback.protocolRejected || nonLoopback.controlEOF {
		t.Fatal("non-loopback inspector control address accepted")
	}
}

func TestInspectorWaitRegistrationRequiresEngineReady(t *testing.T) {
	const bootstrap = "file:///compiled/bootstrap.js"
	server := &inspectorServer{client: http.DefaultClient}
	unregistered := func(target *inspectorTarget, message string) {
		t.Helper()
		if _, err := server.metadata(context.Background(), target); err == nil || err.Error() != "inspector has not registered" {
			t.Fatalf("%s: %v", message, err)
		}
		select {
		case <-target.registered:
			t.Fatal(message + ": registration channel closed")
		default:
		}
	}

	// A v2 archive can be relabelled in a self-authored manifest, but its old
	// MAIN -> ADDR sequence cannot satisfy the runtime protocol. Once ADDR is
	// observed out of order, a marker printed later by application code cannot
	// recover or publish the target.
	relabelled := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	relabelled.readControl(strings.NewReader("GO_EDGE_INSPECTOR_MAIN " + bootstrap + "\nGO_EDGE_INSPECTOR_ADDR 127.0.0.1:12345\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\n"))
	unregistered(relabelled, "relabelled v2 target became discoverable")

	wrongVersion := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	wrongVersion.readControl(strings.NewReader("GO_EDGE_INSPECTOR_MAIN " + bootstrap + "\nGO_EDGE_INSPECTOR_PROTOCOL v2 inspect\nGO_EDGE_INSPECTOR_ADDR 127.0.0.1:12345\n"))
	unregistered(wrongVersion, "v2 protocol marker became discoverable")
	legacyV4 := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	legacyV4.readControl(strings.NewReader("GO_EDGE_INSPECTOR_MAIN " + bootstrap + "\nGO_EDGE_INSPECTOR_PROTOCOL v4 inspect\nGO_EDGE_INSPECTOR_ADDR 127.0.0.1:12345\n"))
	unregistered(legacyV4, "v4 protocol marker became discoverable")

	backend := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(out).Encode([]map[string]string{{"url": bootstrap, "id": "root"}})
	}))
	defer backend.Close()
	server.client = backend.Client()
	address := strings.TrimPrefix(backend.URL, "http://")
	target := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	if !target.startup("GO_EDGE_INSPECTOR_MAIN "+bootstrap) || !target.startup("GO_EDGE_INSPECTOR_PROTOCOL v5 inspect") {
		t.Fatal("valid v5 inspect prelude rejected")
	}
	unregistered(target, "inspect target published before its address")

	// Exercise metadata readers concurrently with final registration. Under
	// `go test -race` this covers every protocol field read by discovery.
	start := make(chan struct{})
	lookupErrors := make(chan error, 64)
	var readers sync.WaitGroup
	for i := 0; i < cap(lookupErrors); i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			_, err := server.metadata(context.Background(), target)
			if err != nil && err.Error() != "inspector has not registered" {
				lookupErrors <- err
			}
		}()
	}
	close(start)
	if !target.startup("GO_EDGE_INSPECTOR_ADDR " + address) {
		t.Fatal("valid v5 inspect address rejected")
	}
	target.finishControl("")
	readers.Wait()
	close(lookupErrors)
	for err := range lookupErrors {
		t.Fatalf("concurrent metadata lookup: %v", err)
	}
	select {
	case <-target.registered:
	default:
		t.Fatal("ordinary inspect did not register after the v5 handshake")
	}
	if metadata, err := server.metadata(context.Background(), target); err != nil || metadata["id"] != "root" {
		t.Fatalf("registered v5 metadata: %+v %v", metadata, err)
	}

	for _, mode := range []string{"inspect-wait", "inspect-brk"} {
		registered := make(chan struct{})
		waiting := &inspectorTarget{kind: "user", mode: mode, registered: registered, controlDone: make(chan struct{})}
		if !waiting.startup("GO_EDGE_INSPECTOR_MAIN "+bootstrap) || !waiting.startup("GO_EDGE_INSPECTOR_PROTOCOL v5 "+mode) || !waiting.startup("GO_EDGE_INSPECTOR_ADDR "+address) {
			t.Fatalf("valid %s startup markers rejected", mode)
		}
		unregistered(waiting, mode+" target published before engine wait readiness")
		if !waiting.startup("GO_EDGE_INSPECTOR_WAIT_READY " + mode) {
			t.Fatalf("valid %s wait-ready marker rejected", mode)
		}
		waiting.finishControl("")
		select {
		case <-registered:
		default:
			t.Fatalf("%s did not register after its wait-ready marker", mode)
		}
		if waiting.startup("GO_EDGE_INSPECTOR_WAIT_READY " + mode) {
			t.Fatalf("duplicate %s wait-ready marker accepted", mode)
		}
	}

	mismatched := &inspectorTarget{kind: "user", mode: "inspect-wait", registered: make(chan struct{}), controlDone: make(chan struct{})}
	if !mismatched.startup("GO_EDGE_INSPECTOR_MAIN "+bootstrap) || !mismatched.startup("GO_EDGE_INSPECTOR_PROTOCOL v5 inspect-wait") || !mismatched.startup("GO_EDGE_INSPECTOR_ADDR "+address) {
		t.Fatal("mismatched wait fixture prelude rejected")
	}
	if mismatched.startup("GO_EDGE_INSPECTOR_WAIT_READY inspect-brk") || mismatched.startup("GO_EDGE_INSPECTOR_WAIT_READY inspect-wait") {
		t.Fatal("mismatched wait mode did not terminally reject registration")
	}
	mismatched.finishControl("")
	unregistered(mismatched, "mismatched wait target became discoverable")

	malformed := [][]byte{
		[]byte("GO_EDGE_INSPECTOR_MAIN " + bootstrap),
		[]byte("GO_EDGE_INSPECTOR_MAIN " + bootstrap + "\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR " + address + "\nTRAILING\n"),
		append([]byte("GO_EDGE_INSPECTOR_MAIN "), []byte{0xff, '\n'}...),
		bytes.Repeat([]byte{'x'}, inspectorControlLimit+1),
		[]byte("GO_EDGE_INSPECTOR_MAIN file:///" + strings.Repeat("a", 4030) + "/bootstrap.js\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR " + address + "\n"),
		[]byte("GO_EDGE_INSPECTOR_MAIN " + bootstrap + "\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect-wait\nGO_EDGE_INSPECTOR_ADDR " + address + "\n"),
	}
	for index, transcript := range malformed {
		mode := "inspect"
		if index == len(malformed)-1 {
			mode = "inspect-wait"
		}
		candidate := &inspectorTarget{kind: "user", mode: mode, registered: make(chan struct{}), controlDone: make(chan struct{})}
		candidate.readControl(bytes.NewReader(transcript))
		if !candidate.protocolRejected || candidate.controlEOF || candidate.controlError() == nil {
			t.Fatalf("malformed control transcript %d accepted", index)
		}
		unregistered(candidate, "malformed control transcript became discoverable")
	}

	wrongIdentity := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	wrongIdentity.readControlVerified(strings.NewReader("GO_EDGE_INSPECTOR_MAIN "+bootstrap+"\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR "+address+"\n"), func() error {
		return errors.New("worker retained root identity")
	})
	if !wrongIdentity.protocolRejected || wrongIdentity.controlEOF || wrongIdentity.controlError() == nil {
		t.Fatal("identity verification failure accepted a complete transcript")
	}
	unregistered(wrongIdentity, "wrong-identity target became discoverable")

	pipeTarget := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer controlRead.Close()
		pipeTarget.readControl(controlRead)
	}()
	if _, err := io.WriteString(controlWrite, "GO_EDGE_INSPECTOR_MAIN "+bootstrap+"\nGO_EDGE_INSPECTOR_PROTOCOL v5 inspect\nGO_EDGE_INSPECTOR_ADDR "+address+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pipeTarget.registered:
		t.Fatal("complete transcript registered before writer EOF")
	default:
	}
	if err := controlWrite.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-readerDone:
	case <-time.After(time.Second):
		t.Fatal("control reader did not finish after writer close")
	}
	select {
	case <-pipeTarget.registered:
	default:
		t.Fatal("pipe transcript did not register after EOF")
	}

	gateTarget := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	bootstrapRead, bootstrapWrite := io.Pipe()
	bootstrapResult := make(chan error, 1)
	bootstrapData := make(chan []byte, 1)
	go func() {
		bootstrapResult <- gateTarget.writeBootstrapAfterControl(bootstrapWrite, []byte("sealed-config"))
	}()
	go func() {
		data, _ := io.ReadAll(bootstrapRead)
		bootstrapData <- data
	}()
	select {
	case data := <-bootstrapData:
		t.Fatalf("bootstrap input released before attestation: %q", data)
	case <-time.After(20 * time.Millisecond):
	}
	if !gateTarget.startup("GO_EDGE_INSPECTOR_MAIN "+bootstrap) || !gateTarget.startup("GO_EDGE_INSPECTOR_PROTOCOL v5 inspect") || !gateTarget.startup("GO_EDGE_INSPECTOR_ADDR "+address) {
		t.Fatal("stdin gate fixture transcript rejected")
	}
	select {
	case data := <-bootstrapData:
		t.Fatalf("bootstrap input released before control EOF: %q", data)
	case <-time.After(20 * time.Millisecond):
	}
	gateTarget.finishControl("")
	if err := <-bootstrapResult; err != nil {
		t.Fatal(err)
	}
	if data := <-bootstrapData; string(data) != "sealed-config" {
		t.Fatalf("bootstrap input after attestation: %q", data)
	}

	failedGate := &inspectorTarget{kind: "user", mode: "inspect", registered: make(chan struct{}), controlDone: make(chan struct{})}
	failedRead, failedWrite := io.Pipe()
	failedData := make(chan []byte, 1)
	failedResult := make(chan error, 1)
	go func() { failedResult <- failedGate.writeBootstrapAfterControl(failedWrite, []byte("must-not-run")) }()
	go func() {
		data, _ := io.ReadAll(failedRead)
		failedData <- data
	}()
	failedGate.finishControl("stock engine sent no control transcript")
	if err := <-failedResult; err == nil {
		t.Fatal("failed attestation released bootstrap writer without error")
	}
	if data := <-failedData; len(data) != 0 {
		t.Fatalf("failed attestation released bootstrap data: %q", data)
	}

	for mode, expected := range map[string]string{
		"inspect":      "--inspect=127.0.0.1:0",
		"inspect-brk":  "--inspect-brk=127.0.0.1:0",
		"inspect-wait": "--inspect-wait=127.0.0.1:0",
	} {
		if actual, err := inspectorCLIFlag(mode); err != nil || actual != expected {
			t.Fatalf("CommonJS inspector flag for %s: %q %v", mode, actual, err)
		}
	}
	if _, err := inspectorCLIFlag("invalid"); err == nil {
		t.Fatal("invalid CommonJS inspector mode accepted")
	}
}

func TestInspectorMetadataSelectsRootAmongChildTargets(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, request *http.Request) {
		json.NewEncoder(out).Encode([]map[string]string{{"url": "file:///compiled/child.ts"}, {"url": "file:///compiled/tmp/go-edge-state/bootstrap.js", "id": "root"}})
	}))
	defer backend.Close()
	s := &inspectorServer{client: backend.Client()}
	target := &inspectorTarget{address: strings.TrimPrefix(backend.URL, "http://"), bootstrapURL: "file:///compiled/tmp/go-edge-state/bootstrap.js", relativeEntry: "../../app/hello/index.ts"}
	metadata, err := s.metadata(context.Background(), target)
	if err != nil || metadata["id"] != "root" || target.sourceURL(metadata) != "file:///compiled/app/hello/index.ts" {
		t.Fatalf("root target mapping: %+v %v", metadata, err)
	}
}

func TestInspectorDiscoveryRejectsMalformedUUIDs(t *testing.T) {
	s := &inspectorServer{manager: &Manager{workers: map[string]*Worker{}}}
	for _, raw := range []string{"bad", "gggggggg-gggg-gggg-gggg-gggggggggggg", "0000000-00000-0000-0000-000000000000"} {
		response := httptest.NewRecorder()
		s.ServeHTTP(response, httptest.NewRequest("GET", "/ws/"+raw, nil))
		if response.Code != 400 || response.Body.String() != "Malformed inspector UUID" {
			t.Fatalf("malformed %s: %d %s", raw, response.Code, response.Body.String())
		}
	}
	for _, raw := range []string{"01234567-89AB-CDEF-0123-456789ABCDEF", "0123456789abcdef0123456789abcdef", "urn:uuid:01234567-89ab-cdef-0123-456789abcdef", "{01234567-89ab-cdef-0123-456789abcdef}"} {
		id, valid := inspectorUUID(raw)
		if !valid || id != "01234567-89ab-cdef-0123-456789abcdef" {
			t.Fatalf("valid inspector UUID rejected: %s", raw)
		}
	}
}
