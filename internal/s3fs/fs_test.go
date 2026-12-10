package s3fs

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestCloseClosesIdleHTTPConnections(t *testing.T) {
	idle := make(chan struct{}, 1)
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateIdle:
			select {
			case idle <- struct{}{}:
			default:
			}
		case http.StateClosed:
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	server.Start()
	defer server.Close()

	f, err := New(context.Background(), Config{
		EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "close-test", SecretAccessKey: "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket := "close-test"
	if _, err = f.client.HeadBucket(context.Background(), &s3.HeadBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-idle:
	case <-time.After(2 * time.Second):
		t.Fatal("S3 connection did not become idle")
	}
	f.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("S3 idle connection remained open after Close")
	}
	// Close remains idempotent after the transport has been drained.
	f.Close()
}

func TestLocalS3FilesDirectoriesAndMultipart(t *testing.T) {
	endpoint := os.Getenv("TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("TEST_S3_ENDPOINT is required for disposable S3 tests")
	}
	ctx := context.Background()
	f, err := New(ctx, Config{EndpointURL: endpoint, Region: "us-east-1", ForcePathStyle: true, Credentials: &Credentials{AccessKeyID: "edge-parity-test", SecretAccessKey: "edge-parity-local-only-password"}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bucket := fmt.Sprintf("edge-unit-%d", time.Now().UnixNano())
	if _, err = f.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	root := "/s3/" + bucket
	defer func() {
		_ = f.Remove(ctx, root, true)
		_, _ = f.client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &bucket})
	}()
	if err = f.Mkdir(ctx, root+"/a/b", true); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("part-bytes"), 700000)
	id, err := f.Open(ctx, root+"/a/b/file", OpenOptions{Create: true, Write: true, Truncate: true})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := f.File(id)
	if n, e := file.Write(ctx, data); e != nil || n != len(data) {
		t.Fatalf("write: %d %v", n, e)
	}
	if err = file.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err = f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: aws.String("a/b/file")}); !isMissing(err) {
		t.Fatalf("sync published unclosed object: %v", err)
	}
	if err = f.CloseFile(id); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat(ctx, root+"/a/b/file")
	if err != nil || info.Size != int64(len(data)) || !info.IsFile {
		t.Fatalf("stat: %+v %v", info, err)
	}
	id, err = f.Open(ctx, root+"/a/b/file", OpenOptions{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	file, _ = f.File(id)
	var actual []byte
	for {
		chunk, e := file.Read(ctx, 65536)
		if e != nil {
			t.Fatal(e)
		}
		if chunk == nil {
			break
		}
		actual = append(actual, chunk...)
	}
	if !bytes.Equal(actual, data) {
		t.Fatalf("multipart/read length: %d / %d", len(actual), len(data))
	}
	if err = f.CloseFile(id); err != nil {
		t.Fatal(err)
	}
	if err = f.Copy(ctx, root+"/a/b/file", root+"/a/copy space.txt"); err != nil {
		t.Fatal(err)
	}
	entries, err := f.ReadDir(ctx, root+"/a")
	if err != nil || len(entries) != 2 || entries[0].Name != "b" || !entries[0].IsDirectory || entries[1].Name != "copy space.txt" {
		t.Fatalf("directory: %+v %v", entries, err)
	}
	if _, err = f.Open(ctx, root+"/a/b/file", OpenOptions{CreateNew: true, Write: true}); err == nil {
		t.Fatal("createNew overwrote existing object")
	}
	if err = f.Remove(ctx, root+"/a", true); err != nil {
		t.Fatal(err)
	}
	entries, err = f.ReadDir(ctx, root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("remove recursive: %+v %v", entries, err)
	}
}

func TestMultipartFullPartUploadRunsBeforeSync(t *testing.T) {
	partStarted := make(chan struct{})
	releasePart := make(chan struct{})
	var partOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPost:
			if _, ok := r.URL.Query()["uploads"]; ok {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><UploadId>upload-1</UploadId></InitiateMultipartUploadResult>`))
				return
			}
			if r.URL.Query().Get("uploadId") == "upload-1" {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ETag>"complete"</ETag></CompleteMultipartUploadResult>`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			if r.URL.Query().Get("uploadId") != "upload-1" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("partNumber") == "1" {
				partOnce.Do(func() { close(partStarted) })
				<-releasePart
			}
			// Drain the staged part before returning. Without this, net/http may
			// reset the connection while the client is still writing the 5 MiB
			// request body, making this scheduling test flaky under -race.
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("ETag", `"part"`)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Create: true, Write: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.File(id)
	if err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		n, err := file.Write(context.Background(), bytes.Repeat([]byte("x"), partSize+1))
		writeDone <- struct {
			n   int
			err error
		}{n, err}
	}()
	select {
	case <-partStarted:
	case <-time.After(time.Second):
		t.Fatal("full multipart part was not uploaded in the background")
	}
	select {
	case result := <-writeDone:
		if result.err != nil || result.n != partSize+1 {
			t.Fatalf("write = %d, %v", result.n, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("write waited for the background part upload")
	}

	syncDone := make(chan error, 1)
	go func() { syncDone <- file.Sync() }()
	select {
	case err := <-syncDone:
		t.Fatalf("sync completed before the provider released the part: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releasePart)
	select {
	case err := <-syncDone:
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("sync did not join the background part upload")
	}
	if err := f.CloseFile(id); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
}

func TestMultipartPartFailureIsReturnedBySyncAndAbortedOnClose(t *testing.T) {
	aborted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPost:
			if _, ok := r.URL.Query()["uploads"]; ok {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><UploadId>upload-failure</UploadId></InitiateMultipartUploadResult>`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>part failed</Message></Error>`))
		case http.MethodDelete:
			if r.URL.Query().Get("uploadId") == "upload-failure" {
				select {
				case <-aborted:
				default:
					close(aborted)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Create: true, Write: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.File(id)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := file.Write(context.Background(), bytes.Repeat([]byte("x"), partSize+1)); err != nil || n != partSize+1 {
		t.Fatalf("write = %d, %v", n, err)
	}
	if err := file.Sync(); err == nil || !strings.Contains(err.Error(), "multipart part 1") {
		t.Fatalf("sync error = %v", err)
	}
	if err := f.CloseFile(id); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	select {
	case <-aborted:
	case <-time.After(time.Second):
		t.Fatal("failed multipart upload was not aborted")
	}
}

func TestFlushDrainsTasksRegisteredDuringWait(t *testing.T) {
	first, second := make(chan struct{}), make(chan struct{})
	f := &FS{background: map[chan struct{}]bool{first: true}}
	go func() {
		<-first
		f.mu.Lock()
		delete(f.background, first)
		f.background[second] = true
		f.mu.Unlock()
		close(second)
		f.mu.Lock()
		delete(f.background, second)
		f.mu.Unlock()
	}()
	close(first)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.background) != 0 {
		t.Fatalf("background tasks remain: %d", len(f.background))
	}
}

func TestProviderHeadErrorIsNotMappedToNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>provider failed</Message></Error>`))
	}))
	defer server.Close()
	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, err = f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Read: true})
	if err == nil || isMissing(err) {
		t.Fatalf("provider error = %v", err)
	}
}

func TestReadDirUsesRequestedPrefixWhenProviderOmitsResponsePrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("list-type") != "2" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>bucket</Name>
  <KeyCount>2</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>dir/file.txt</Key></Contents>
  <CommonPrefixes><Prefix>dir/nested/</Prefix></CommonPrefixes>
</ListBucketResult>`))
	}))
	defer server.Close()

	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: aws.Int(1)}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	entries, err := f.ReadDir(context.Background(), "/s3/bucket/dir")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name != "nested" || !entries[0].IsDirectory || entries[1].Name != "file.txt" || !entries[1].IsFile {
		t.Fatalf("entries with omitted response prefix: %+v", entries)
	}
}

func TestCopyEncodesKeySegmentsWithoutChangingPath(t *testing.T) {
	copySource := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !r.URL.Query().Has("x-id") || r.URL.Query().Get("x-id") != "CopyObject" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		copySource <- r.Header.Get("X-Amz-Copy-Source")
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<CopyObjectResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ETag>"x"</ETag><LastModified>2024-01-01T00:00:00Z</LastModified></CopyObjectResult>`))
	}))
	defer server.Close()

	maxAttempts := 1
	f, err := New(context.Background(), Config{
		EndpointURL:    server.URL,
		Region:         "us-east-1",
		ForcePathStyle: true,
		Credentials:    &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
		RetryConfig:    &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	err = f.Copy(context.Background(), "/s3/source-bucket/a/b space/x?y", "/s3/destination-bucket/copied")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-copySource:
		want := "source-bucket/a/b%20space/x%3Fy"
		if got != want {
			t.Fatalf("x-amz-copy-source = %q, want %q", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("CopyObject request was not observed")
	}
}

func TestRecursiveDeleteSurfacesPerObjectProviderErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			_, _ = w.Write([]byte(`<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Error><Key>prefix/a</Key><Code>AccessDenied</Code><Message>denied</Message></Error></DeleteResult>`))
			return
		}
		_, _ = w.Write([]byte(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bucket</Name><KeyCount>2</KeyCount><IsTruncated>false</IsTruncated><Contents><Key>prefix/a</Key></Contents><Contents><Key>prefix/b</Key></Contents></ListBucketResult>`))
	}))
	defer server.Close()
	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = f.Remove(context.Background(), "/s3/bucket/prefix", true)
	if err == nil || !strings.Contains(err.Error(), "prefix/a") || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("delete error = %v", err)
	}
}

func TestRecursiveDeleteBatchesProviderLimit(t *testing.T) {
	var deleteBatchSizes []int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read delete request: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			mu.Lock()
			deleteBatchSizes = append(deleteBatchSizes, bytes.Count(body, []byte("<Key>")))
			mu.Unlock()
			_, _ = w.Write([]byte(`<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			continuation := r.URL.Query().Get("continuation-token")
			start, end := 0, 1000
			truncated := `true`
			next := `<NextContinuationToken>second</NextContinuationToken>`
			if continuation == "second" {
				start, end = 1000, 1001
				truncated = `false`
				next = ""
			}
			var body strings.Builder
			body.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bucket</Name><KeyCount>`)
			body.WriteString(fmt.Sprintf("%d", end-start))
			body.WriteString(`</KeyCount><IsTruncated>`)
			body.WriteString(truncated)
			body.WriteString(`</IsTruncated>`)
			body.WriteString(next)
			for i := start; i < end; i++ {
				body.WriteString(fmt.Sprintf(`<Contents><Key>prefix/object-%04d</Key></Contents>`, i))
			}
			body.WriteString(`</ListBucketResult>`)
			_, _ = w.Write([]byte(body.String()))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Remove(context.Background(), "/s3/bucket/prefix", true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := append([]int(nil), deleteBatchSizes...)
	mu.Unlock()
	if len(got) != 2 || got[0] != 1000 || got[1] != 1 {
		t.Fatalf("delete batch sizes = %v, want [1000 1]", got)
	}
}

func TestCloseHidesBackgroundPutErrorAndFlushesIt(t *testing.T) {
	putStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPut {
			select {
			case <-putStarted:
			default:
				close(putStarted)
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>put failed</Message></Error>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	maxAttempts := 1
	f, err := New(context.Background(), Config{EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Create: true, Write: true})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := f.File(id)
	if _, err = file.Write(context.Background(), []byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err = f.CloseFile(id); err != nil {
		t.Fatalf("close exposed upload error: %v", err)
	}
	select {
	case <-putStarted:
	case <-time.After(time.Second):
		t.Fatal("background put did not run")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = f.Flush(ctx); err != nil {
		t.Fatalf("flush returned background upload error: %v", err)
	}
}

func TestReadFileUsesNativeHeadGetAndErrorPhases(t *testing.T) {
	for _, test := range []struct {
		name         string
		mode         string
		wantRequests []string
		wantData     string
		wantError    string
	}{
		{name: "success", mode: "success", wantRequests: []string{http.MethodHead, http.MethodGet}, wantData: "abcdef"},
		{name: "head provider failure", mode: "head-error", wantRequests: []string{http.MethodHead}, wantError: "service error: readfile '/s3/bucket/object'"},
		{name: "get provider failure", mode: "get-error", wantRequests: []string{http.MethodHead, http.MethodGet}, wantError: "service error: readfile '/s3/bucket/object'"},
		{name: "body streaming failure", mode: "body-error", wantRequests: []string{http.MethodHead, http.MethodGet}, wantError: "streaming error: readfile '/s3/bucket/object'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method)
				if r.Method == http.MethodHead {
					if test.mode == "head-error" {
						w.Header().Set("Content-Type", "application/xml")
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("Content-Length", "6")
					w.WriteHeader(http.StatusOK)
					return
				}
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				switch test.mode {
				case "get-error":
					w.Header().Set("Content-Type", "application/xml")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`<Error><Code>ServiceUnavailable</Code><Message>read failed</Message></Error>`))
				case "body-error":
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
					_ = rw.Flush()
					_ = conn.Close()
				default:
					w.Header().Set("Content-Length", "6")
					_, _ = w.Write([]byte("abcdef"))
				}
			}))
			defer server.Close()
			maxAttempts := 1
			f, err := New(context.Background(), Config{
				EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
				Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
				RetryConfig: &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			data, err := f.ReadFile(context.Background(), "/s3/bucket/object", 0)
			if test.wantError == "" {
				if err != nil || string(data) != test.wantData {
					t.Fatalf("ReadFile = %q, %v", data, err)
				}
			} else if err == nil || err.Error() != test.wantError || data != nil {
				t.Fatalf("ReadFile = %q, %v; want %q", data, err, test.wantError)
			}
			if fmt.Sprint(requests) != fmt.Sprint(test.wantRequests) {
				t.Fatalf("requests = %v, want %v", requests, test.wantRequests)
			}
		})
	}
}

func TestReadPreservesNativeInitialProviderEOFAndStrictWholeFileError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.Header().Set("Content-Length", "1")
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("provider unavailable"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	maxAttempts := 1
	f, err := New(context.Background(), Config{
		EndpointURL:    server.URL,
		Region:         "us-east-1",
		ForcePathStyle: true,
		Credentials:    &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
		RetryConfig:    &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	id, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.File(id)
	if err != nil {
		t.Fatal(err)
	}
	data, err := file.Read(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if data != nil {
		t.Fatalf("provider failure returned data: %v", data)
	}
	if file.reader != nil {
		t.Fatal("failed GET left a response body attached")
	}

	strictID, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := f.File(strictID)
	if err != nil {
		t.Fatal(err)
	}
	strict.strictRead = true
	if data, err := strict.Read(context.Background(), 1); err == nil || data != nil {
		t.Fatalf("strict whole-file read = %q, %v; want provider error", data, err)
	}
}

func TestReadUsesFilesystemContext(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.Header().Set("Content-Length", "1")
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			close(started)
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	maxAttempts := 1
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	f, err := New(parentCtx, Config{
		EndpointURL:    server.URL,
		Region:         "us-east-1",
		ForcePathStyle: true,
		Credentials:    &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
		RetryConfig:    &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	id, err := f.Open(parentCtx, "/s3/bucket/object", OpenOptions{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.File(id)
	if err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		data []byte
		err  error
	}
	result := make(chan readResult, 1)
	go func() {
		data, err := file.Read(context.Background(), 1)
		result <- readResult{data: data, err: err}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("GET was not issued")
	}
	cancelParent()
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.data != nil {
			t.Fatalf("cancelled provider call returned data: %v", got.data)
		}
	case <-time.After(time.Second):
		t.Fatal("filesystem cancellation did not abort GET")
	}
}

func TestReadResumesTransientBodyFailure(t *testing.T) {
	var gets atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.Header().Set("Content-Length", "6")
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if gets.Add(1) == 1 {
				hijacker, ok := w.(http.Hijacker)
				if !ok {
					t.Errorf("test server does not support hijacking")
					return
				}
				conn, rw, err := hijacker.Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
				_ = rw.Flush()
				_ = conn.Close()
				return
			}
			if got := r.Header.Get("Range"); got != "bytes=3-" {
				t.Errorf("range = %q, want bytes=3-", got)
			}
			w.Header().Set("Content-Length", "3")
			w.Header().Set("Content-Range", "bytes 3-5/6")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("def"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	maxAttempts := 1
	f, err := New(context.Background(), Config{
		EndpointURL:    server.URL,
		Region:         "us-east-1",
		ForcePathStyle: true,
		Credentials:    &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
		RetryConfig:    &RetryConfig{Mode: "standard", MaxAttempts: &maxAttempts},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	id, err := f.Open(context.Background(), "/s3/bucket/object", OpenOptions{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.File(id)
	if err != nil {
		t.Fatal(err)
	}
	data, err := file.Read(context.Background(), 6)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "abcdef" {
		t.Fatalf("data = %q, want abcdef", data)
	}
	if got := gets.Load(); got != 2 {
		t.Fatalf("GET requests = %d, want 2", got)
	}
}
