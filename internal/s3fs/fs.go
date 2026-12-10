package s3fs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

type Error struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

type readFileOperationError struct {
	phase string
	path  string
	cause error
}

func (e *Error) Error() string { return e.Message }
func (e *readFileOperationError) Error() string {
	return fmt.Sprintf("%s error: readfile '%s'", e.phase, e.path)
}
func (e *readFileOperationError) Unwrap() error { return e.cause }
func readFileError(phase, path string, cause error) error {
	return &readFileOperationError{phase: phase, path: path, cause: cause}
}
func missing() error     { return &Error{"NotFound", "No such file or directory (os error 2)", "ENOENT"} }
func unsupported() error { return &Error{"NotSupported", "The operation is not supported", "ENOTSUP"} }
func invalid() error     { return &Error{"TypeError", "invalid input parameter", "EINVAL"} }
func badResource() error { return &Error{"BadResource", "Bad resource ID", "EBADF"} }
func isMissing(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && (api.ErrorCode() == "NotFound" || api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NoSuchBucket")
}
func normalize(p string) (bucket, key string, err error) {
	if strings.ContainsRune(p, 0) || !(p == "/s3" || strings.HasPrefix(p, "/s3/")) {
		return "", "", invalid()
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/s3/") {
		return "", "", invalid()
	}
	parts := strings.SplitN(strings.TrimPrefix(p, "/s3/"), "/", 2)
	if parts[0] == "" {
		return "", "", invalid()
	}
	bucket = parts[0]
	if len(parts) == 2 {
		key = parts[1]
	}
	return
}

type FS struct {
	client     *s3.Client
	transport  *http.Transport
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	next       uint64
	files      map[uint64]*File
	background map[chan struct{}]bool
	closed     bool
}

// S3 limits a DeleteObjects request to 1000 object identifiers. The native
// adapter currently sends one request for the whole recursive listing, which
// fails against providers that enforce that limit. Keep the provider limit in
// one place so the Go implementation can safely handle large prefixes while
// preserving the same per-object error formatting.
const deleteObjectsBatchSize = 1000

func New(ctx context.Context, c Config) (*FS, error) {
	client, transport, err := c.clientWithTransport()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &FS{client: client, transport: transport, ctx: ctx, cancel: cancel, files: map[uint64]*File{}, background: map[chan struct{}]bool{}}, nil
}
func (f *FS) Flush(ctx context.Context) error {
	// A close can register a background upload while an earlier upload is
	// draining. Native FuturesUnordered is consumed until empty, so repeat the
	// snapshot after every batch instead of returning after the first snapshot.
	for {
		f.mu.Lock()
		if len(f.background) == 0 {
			f.mu.Unlock()
			return nil
		}
		waiting := make([]chan struct{}, 0, len(f.background))
		for ch := range f.background {
			waiting = append(waiting, ch)
		}
		f.mu.Unlock()
		if len(waiting) == 0 {
			return nil
		}
		for _, ch := range waiting {
			select {
			case <-ch:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}
func (f *FS) Close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	ids := make([]uint64, 0, len(f.files))
	for id := range f.files {
		ids = append(ids, id)
	}
	f.mu.Unlock()
	for _, id := range ids {
		_ = f.CloseFile(id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = f.Flush(ctx)
	f.cancel()
	f.transport.CloseIdleConnections()
}

type OpenOptions struct {
	Read, Write, Append, Create, Truncate bool
	CreateNew                             bool `json:"createNew"`
}

func (f *FS) Open(ctx context.Context, p string, o OpenOptions) (uint64, error) {
	if err := f.Flush(ctx); err != nil {
		return 0, err
	}
	b, k, err := normalize(p)
	if err != nil {
		return 0, err
	}
	if k == "" {
		return 0, invalid()
	}
	head, err := f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &k})
	missingObject := isMissing(err)
	if err != nil && !missingObject {
		return 0, err
	}
	if missingObject && !o.Create && !o.CreateNew {
		return 0, missing()
	}
	file := &File{fs: f, bucket: b, key: k}
	if head != nil {
		file.sizeHint = aws.ToInt64(head.ContentLength)
	}
	if missingObject || o.Truncate {
		file.mode = "write"
	} else if o.CreateNew {
		return 0, &Error{"AlreadyExists", "File exists (os error 17)", "EEXIST"}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, badResource()
	}
	f.next++
	f.files[f.next] = file
	return f.next, nil
}

// ReadFile is the single-request path used by Deno.readFile/readTextFile.
// Unlike handle-based reads, it can stream the object directly into one binary
// RPC response, avoiding open/read/close control round trips and JSON/base64
// expansion for the common whole-file case.
func (f *FS) ReadFile(ctx context.Context, p string, maxBytes int64) ([]byte, error) {
	if err := f.Flush(ctx); err != nil {
		return nil, err
	}
	b, k, err := normalize(p)
	if err != nil {
		return nil, err
	}
	if k == "" {
		return nil, invalid()
	}
	// Native opens the S3 object before its read-all operation, so retry policy,
	// missing-object handling and provider request ordering are all observed on
	// HEAD before GET. Keep the optimized one-shot response, but preserve that
	// externally visible filesystem contract.
	head, err := f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &k})
	if isMissing(err) {
		return nil, missing()
	}
	if err != nil {
		return nil, readFileError("service", p, err)
	}
	if maxBytes > 0 && head != nil && aws.ToInt64(head.ContentLength) > maxBytes {
		return nil, &Error{"ReadFileTooLarge", "S3 readFile exceeds the one-shot response limit", "EFBIG"}
	}
	out, err := f.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &b, Key: &k})
	if err != nil {
		return nil, readFileError("service", p, err)
	}
	if out == nil || out.Body == nil {
		return nil, readFileError("service", p, errors.New("S3 get object returned no body"))
	}
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, readFileError("streaming", p, err)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, &Error{"ReadFileTooLarge", "S3 readFile exceeds the one-shot response limit", "EFBIG"}
	}
	return data, nil
}

func (f *FS) File(id uint64) (*File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.files[id]
	if v == nil {
		return nil, badResource()
	}
	return v, nil
}

func (f *FS) CloseFile(id uint64) error {
	f.mu.Lock()
	file := f.files[id]
	if file == nil {
		f.mu.Unlock()
		return badResource()
	}
	delete(f.files, id)
	done := make(chan struct{})
	f.background[done] = true
	f.mu.Unlock()
	// Native dropping a handle queues final upload. The next filesystem barrier
	// waits for it; close itself does not expose upload errors to the JS caller.
	go func() {
		file.mu.Lock()
		file.closed = true
		if err := file.finish(f.ctx); err != nil {
			slog.Error("S3 background upload failed", "error", err)
		}
		file.mu.Unlock()
		f.mu.Lock()
		delete(f.background, done)
		close(done)
		f.mu.Unlock()
	}()
	return nil
}
func (f *FS) Mkdir(ctx context.Context, p string, recursive bool) error {
	b, k, err := normalize(p)
	if err != nil {
		return err
	}
	if k == "" {
		return invalid()
	}
	keys := []string{k}
	if recursive {
		keys = nil
		parts := strings.Split(k, "/")
		for i := range parts {
			keys = append(keys, strings.Join(parts[:i+1], "/"))
		}
	} else if parent := path.Dir(k); parent != "." {
		_, err = f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &parent})
		if isMissing(err) {
			return fmt.Errorf("No such file or directory: %s", parent)
		}
		if err != nil {
			return err
		}
	}
	for _, key := range keys {
		key += "/"
		_, err = f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &key})
		if err != nil && !isMissing(err) {
			return err
		}
		_, err = f.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &b, Key: &key, Body: bytes.NewReader(nil)})
		if err != nil {
			return err
		}
	}
	return nil
}
func (f *FS) Remove(ctx context.Context, p string, recursive bool) error {
	if err := f.Flush(ctx); err != nil {
		return err
	}
	b, k, err := normalize(p)
	if err != nil {
		return err
	}
	if recursive {
		prefix := k
		if prefix != "" {
			prefix += "/"
		}
		pages := s3.NewListObjectsV2Paginator(f.client, &s3.ListObjectsV2Input{Bucket: &b, Prefix: &prefix})
		var ids []types.ObjectIdentifier
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, obj := range page.Contents {
				if obj.Key != nil {
					ids = append(ids, types.ObjectIdentifier{Key: obj.Key})
				}
			}
		}
		if len(ids) == 0 {
			return nil
		}
		for start := 0; start < len(ids); start += deleteObjectsBatchSize {
			end := start + deleteObjectsBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			out, err := f.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: &b, Delete: &types.Delete{Objects: ids[start:end], Quiet: aws.Bool(true)}})
			if err != nil {
				return err
			}
			if len(out.Errors) > 0 {
				var parts []string
				for _, e := range out.Errors {
					parts = append(parts, fmt.Sprintf("%s(%s): %s", aws.ToString(e.Key), aws.ToString(e.Code), aws.ToString(e.Message)))
				}
				return errors.New(strings.Join(parts, "\n"))
			}
		}
		return nil
	}
	if k == "" {
		return invalid()
	}
	if strings.HasSuffix(p, "/") {
		k += "/"
	}
	_, err = f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &k})
	if isMissing(err) {
		return missing()
	}
	if err != nil {
		return err
	}
	_, err = f.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &b, Key: &k})
	return err
}
func (f *FS) Copy(ctx context.Context, from, to string) error {
	if err := f.Flush(ctx); err != nil {
		return err
	}
	b, k, err := normalize(from)
	if err != nil {
		return err
	}
	db, dk, err := normalize(to)
	if err != nil {
		return err
	}
	if k == "" || dk == "" {
		return invalid()
	}
	// S3's x-amz-copy-source keeps the bucket/key separator and each key
	// segment separator intact. Encode only the individual key segments, as
	// the native runtime does; escaping the whole value turns nested keys into
	// a different source path for providers that do not normalize it.
	source := encodedCopySource(b, k)
	_, err = f.client.CopyObject(ctx, &s3.CopyObjectInput{Bucket: &db, Key: &dk, CopySource: &source})
	if isMissing(err) {
		return missing()
	}
	return err
}

func encodedCopySource(bucket, key string) string {
	segments := strings.Split(key, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return bucket + "/" + strings.Join(segments, "/")
}

type Stat struct {
	IsFile      bool       `json:"isFile"`
	IsDirectory bool       `json:"isDirectory"`
	IsSymlink   bool       `json:"isSymlink"`
	Size        int64      `json:"size"`
	Mtime       *time.Time `json:"mtime"`
}

func (f *FS) Stat(ctx context.Context, p string) (Stat, error) {
	if err := f.Flush(ctx); err != nil {
		return Stat{}, err
	}
	b, k, err := normalize(p)
	if err != nil {
		return Stat{}, err
	}
	if k == "" {
		return Stat{IsDirectory: true}, nil
	}
	prefix := k + "/"
	list, err := f.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &b, Prefix: &prefix, MaxKeys: aws.Int32(1)})
	if err != nil {
		return Stat{}, err
	}
	if aws.ToInt32(list.KeyCount) > 0 {
		return Stat{IsDirectory: true}, nil
	}
	return f.head(ctx, b, k)
}
func (f *FS) head(ctx context.Context, b, k string) (Stat, error) {
	r, err := f.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b, Key: &k})
	if isMissing(err) {
		return Stat{}, missing()
	}
	if err != nil {
		return Stat{}, err
	}
	return Stat{IsFile: true, Size: aws.ToInt64(r.ContentLength), Mtime: r.LastModified}, nil
}

type DirEntry struct {
	Name        string `json:"name"`
	IsFile      bool   `json:"isFile"`
	IsDirectory bool   `json:"isDirectory"`
	IsSymlink   bool   `json:"isSymlink"`
}

func (f *FS) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	if err := f.Flush(ctx); err != nil {
		return nil, err
	}
	b, k, err := normalize(p)
	if err != nil {
		return nil, err
	}
	requestedPrefix := ""
	if k != "" {
		requestedPrefix = k + "/"
	}
	input := &s3.ListObjectsV2Input{Bucket: &b, Delimiter: aws.String("/")}
	if requestedPrefix != "" {
		input.Prefix = aws.String(requestedPrefix)
	}
	pages := s3.NewListObjectsV2Paginator(f.client, input)
	out := []DirEntry{}
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		// Prefix is an optional response member. Some AWS-compatible services
		// omit it even though the request was valid; the requested prefix is
		// the authoritative fallback for interpreting keys in that response.
		prefix := requestedPrefix
		if page.Prefix != nil {
			prefix = aws.ToString(page.Prefix)
		}
		for _, dir := range page.CommonPrefixes {
			key := aws.ToString(dir.Prefix)
			if strings.HasPrefix(key, prefix) && strings.HasSuffix(key, "/") {
				out = append(out, DirEntry{Name: strings.TrimSuffix(strings.TrimPrefix(key, prefix), "/"), IsDirectory: true})
			}
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if strings.HasPrefix(key, prefix) && !strings.HasSuffix(key, "/") {
				out = append(out, DirEntry{Name: strings.TrimPrefix(key, prefix), IsFile: true})
			}
		}
	}
	return out, nil
}

const partSize = 5 << 20

type File struct {
	sizeHint    int64 // immutable HEAD hint; reads still handle object changes
	fs          *FS
	bucket, key string
	mu          sync.Mutex
	closed      bool
	strictRead  bool // whole-file reads propagate provider/body errors like native
	mode        string
	reader      io.ReadCloser
	readOffset  int64
	buffer      []byte
	uploadID    string
	nextPart    int32
	parts       []types.CompletedPart
	uploads     []pendingPartUpload
	uploadErr   error
}

type pendingPartUpload struct {
	number int32
	done   <-chan partUploadResult
}

type partUploadResult struct {
	part types.CompletedPart
	err  error
}

func (f *File) Read(ctx context.Context, size int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, badResource()
	}
	if size < 0 || size > partSize {
		return nil, invalid()
	}
	if size == 0 {
		return []byte{}, nil
	}
	if f.mode == "write" {
		return nil, errors.New("read operation was blocked by another operation")
	}
	if f.reader == nil {
		// A read body can outlive this individual control-RPC request: Deno
		// performs one private call per chunk. Keep the provider request tied to
		// the worker filesystem context, as native does, so the next chunk is not
		// cancelled when the current RPC response is returned.
		out, err := f.fs.client.GetObject(f.fs.ctx, &s3.GetObjectInput{Bucket: &f.bucket, Key: &f.key})
		if err != nil {
			if f.strictRead {
				return nil, err
			}
			return nil, nil
		}
		if out == nil || out.Body == nil {
			return nil, errors.New("S3 get object returned no body")
		}
		f.reader = out.Body
		f.mode = "read"
	}
	data := make([]byte, size)
	filled := 0
	retries := 0
	for filled < len(data) {
		n, err := f.reader.Read(data[filled:])
		filled += n
		f.readOffset += int64(n)
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			// Preserve a body that returned its final bytes together with EOF.
			// The next read must observe the zero-byte EOF and only then release
			// the body; closing here would make every pull reopen the object.
			if filled > 0 {
				return data[:filled], nil
			}
			_ = f.reader.Close()
			f.reader = nil
			f.mode = ""
			f.readOffset = 0
			return nil, nil
		}
		if !retryableReadError(err) {
			_ = f.reader.Close()
			f.reader = nil
			f.mode = ""
			f.readOffset = 0
			return data[:filled], err
		}
		if f.strictRead {
			_ = f.reader.Close()
			f.reader = nil
			f.mode = ""
			f.readOffset = 0
			return data[:filled], err
		}
		if retries > 0 {
			_ = f.reader.Close()
			f.reader = nil
			f.mode = ""
			f.readOffset = 0
			return data[:filled], err
		}
		retries++

		// The native S3 adapter resumes a transiently broken body with a
		// ranged GET from the number of bytes already delivered. Preserve the
		// bytes in this call and let the new body fill the remaining capacity.
		_ = f.reader.Close()
		f.reader = nil
		out, retryErr := f.fs.client.GetObject(f.fs.ctx, &s3.GetObjectInput{
			Bucket: &f.bucket,
			Key:    &f.key,
			Range:  aws.String(fmt.Sprintf("bytes=%d-", f.readOffset)),
		})
		if retryErr != nil {
			f.mode = ""
			f.readOffset = 0
			return data[:filled], retryErr
		}
		if out == nil || out.Body == nil {
			f.mode = ""
			f.readOffset = 0
			return data[:filled], errors.New("S3 ranged get object returned no body")
		}
		f.reader = out.Body
	}
	return data, nil
}

func retryableReadError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ENOTCONN)
}
func (f *File) Write(ctx context.Context, data []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, badResource()
	}
	if f.mode == "read" {
		return 0, errors.New("write operation was blocked by another operation")
	}
	if f.uploadErr != nil {
		return 0, f.uploadErr
	}
	f.mode = "write"
	written := 0
	for len(data) > 0 {
		if len(f.buffer) == partSize {
			if err := f.queuePart(ctx, f.buffer); err != nil {
				return written, err
			}
			f.buffer = f.buffer[:0]
		}
		n := min(partSize-len(f.buffer), len(data))
		f.buffer = append(f.buffer, data[:n]...)
		data = data[n:]
		written += n
	}
	return written, nil
}

func (f *File) queuePart(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if f.uploadErr != nil {
		return f.uploadErr
	}
	if f.uploadID == "" {
		out, err := f.fs.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &f.bucket, Key: &f.key})
		if err != nil {
			return err
		}
		f.uploadID = aws.ToString(out.UploadId)
		if f.uploadID == "" {
			return errors.New("upload id could not be found in the multipart upload response")
		}
	}
	f.nextPart++
	part := f.nextPart
	// Native stores each full part in a temporary mmap-backed file before
	// handing it to an independent background task. Keep the staging buffer
	// bounded without retaining every queued part in the Go heap. A fresh file
	// also lets the caller reuse f.buffer as soon as queuePart returns.
	temp, err := os.CreateTemp("", "go-edge-s3-part-")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	removeTemp := func() { _ = os.Remove(tempPath) }
	if _, err = temp.Write(data); err != nil {
		_ = temp.Close()
		removeTemp()
		return err
	}
	if err = temp.Close(); err != nil {
		removeTemp()
		return err
	}
	done := make(chan partUploadResult, 1)
	f.uploads = append(f.uploads, pendingPartUpload{number: part, done: done})
	uploadID := f.uploadID
	bucket, key := f.bucket, f.key
	client := f.fs.client
	backgroundCtx := f.fs.ctx
	go func() {
		defer removeTemp()
		body, openErr := os.Open(tempPath)
		if openErr != nil {
			done <- partUploadResult{err: fmt.Errorf("multipart part %d: %w", part, openErr)}
			return
		}
		out, err := client.UploadPart(backgroundCtx, &s3.UploadPartInput{
			Bucket: &bucket, Key: &key, UploadId: &uploadID, PartNumber: &part,
			Body: body,
		})
		closeErr := body.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			if out == nil || out.ETag == nil {
				err = errors.New("no e-tag field was found in upload part response")
			} else {
				done <- partUploadResult{part: types.CompletedPart{ETag: out.ETag, PartNumber: &part}}
				return
			}
		}
		done <- partUploadResult{err: fmt.Errorf("multipart part %d: %w", part, err)}
	}()
	return nil
}

// waitPart joins the oldest queued upload. Keeping completion order separate
// from part numbering lets CompleteMultipartUpload sort successful parts even
// when the provider finishes them out of order.
func (f *File) waitPart(ctx context.Context) error {
	if len(f.uploads) == 0 {
		return f.uploadErr
	}
	task := f.uploads[0]
	select {
	case result := <-task.done:
		f.uploads = f.uploads[1:]
		if result.err != nil {
			if f.uploadErr == nil {
				f.uploadErr = result.err
			} else {
				f.uploadErr = errors.Join(f.uploadErr, result.err)
			}
			return result.err
		}
		f.parts = append(f.parts, result.part)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *File) syncUploads(ctx context.Context) error {
	for len(f.uploads) > 0 {
		if err := f.waitPart(ctx); err != nil && ctx.Err() != nil {
			return err
		}
	}
	return f.uploadErr
}
func (f *File) finish(ctx context.Context) error {
	if f.reader != nil {
		f.reader.Close()
		f.reader = nil
	}
	if f.mode != "write" {
		return nil
	}
	if f.uploadID == "" {
		_, err := f.fs.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &f.bucket, Key: &f.key, Body: bytes.NewReader(f.buffer)})
		f.buffer = nil
		return err
	}
	err := f.syncUploads(ctx)
	if len(f.buffer) > 0 {
		if err == nil {
			err = f.queuePart(ctx, f.buffer)
			f.buffer = nil
		}
		if err == nil {
			err = f.syncUploads(ctx)
		}
	}
	if err == nil {
		parts := append([]types.CompletedPart(nil), f.parts...)
		sort.Slice(parts, func(i, j int) bool {
			return aws.ToInt32(parts[i].PartNumber) < aws.ToInt32(parts[j].PartNumber)
		})
		_, err = f.fs.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: &f.bucket, Key: &f.key, UploadId: &f.uploadID, MultipartUpload: &types.CompletedMultipartUpload{Parts: parts}})
	}
	if err != nil {
		_, _ = f.fs.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &f.bucket, Key: &f.key, UploadId: &f.uploadID})
	}
	f.buffer = nil
	return err
}
func (f *File) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return badResource()
	}
	return f.syncUploads(f.fs.ctx)
}
func (f *File) Stat(ctx context.Context) (Stat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return Stat{}, badResource()
	}
	return f.fs.head(ctx, f.bucket, f.key)
}
