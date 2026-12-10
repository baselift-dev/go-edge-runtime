package inference

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/zeebo/xxh3"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Native uses fxhash 0.2.1 fxhash::hash(&str) for URL IDs on its 64-bit Linux platforms.
// Rust's Hash implementation adds a separate 0xff terminator for strings.
func urlID(value string) string {
	var h uint64
	b := []byte(value)
	mix := func(n uint64) { h = (bits.RotateLeft64(h, 5) ^ n) * 0x517cc1b727220a95 }
	for len(b) >= 8 {
		mix(binary.LittleEndian.Uint64(b))
		b = b[8:]
	}
	if len(b) >= 4 {
		mix(uint64(binary.LittleEndian.Uint32(b)))
		b = b[4:]
	}
	for _, value := range b {
		mix(uint64(value))
	}
	mix(255)
	return strconv.FormatUint(h, 10)
}
func cachedDownload(ctx context.Context, kind string, u *url.URL, id string, limit int64) ([]byte, error) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported model URL scheme %q", u.Scheme)
	}
	base := os.Getenv("EXT_AI_CACHE_DIR")
	if base == "" {
		var err error
		base, err = os.UserCacheDir()
		if err != nil {
			return nil, err
		}
	}
	name := filepath.Base(u.Path)
	if name == "." || name == ".." || name == "/" || name == "" {
		return nil, fmt.Errorf("missing filename in URL")
	}
	dir := filepath.Join(base, kind, id)
	path := filepath.Join(dir, name)
	if expected, err := os.ReadFile(path + ".checksum"); err == nil {
		if info, err := os.Stat(path); err == nil && info.Size() <= limit {
			if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(expected)) == fmt.Sprintf("%016x", xxh3.Hash(data)) {
				return data, nil
			}
		}
	}
	request, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("fetch %s: HTTP %d", kind, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", kind, limit)
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(dir, ".download-")
	if err != nil {
		return nil, err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if _, err = file.Write(data); err != nil {
		file.Close()
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return nil, err
	}
	if err = os.WriteFile(path+".checksum", []byte(fmt.Sprintf("%016x", xxh3.Hash(data))), 0600); err != nil {
		return nil, err
	}
	return data, nil
}
