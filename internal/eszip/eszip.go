// Package eszip reads and writes Deno ESZIP v2 containers.
// Format reference: github.com/supabase/eszip, fix-pub-vis-0-80-1, src/v2.rs.
package eszip

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zeebo/xxh3"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxSize = 256 << 20
const VersionKey = "---SUPABASE-ESZIP-VERSION-ESZIP---"
const MetadataKey = "---EDGE-RUNTIME-METADATA---"
const SourceKey = "---SUPABASE-SOURCE-CODE-ESZIP---"

type Module struct {
	Specifier         string
	Source, SourceMap []byte
	Kind              byte
	Redirect          string
}
type Archive struct {
	Modules     []Module
	Checksum    byte
	NPMSnapshot []byte
	NPMRoots    map[string]uint32
}
type cursor struct {
	data []byte
	pos  int
	err  error
}

func (c *cursor) take(n int) []byte {
	if c.err != nil {
		return nil
	}
	if n < 0 || n > len(c.data)-c.pos {
		c.err = io.ErrUnexpectedEOF
		return nil
	}
	out := c.data[c.pos : c.pos+n]
	c.pos += n
	return out
}
func (c *cursor) u32() int {
	b := c.take(4)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint32(b))
}
func (c *cursor) u8() byte {
	b := c.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}
func (c *cursor) str() string {
	b := c.take(c.u32())
	if !utf8.Valid(b) {
		c.err = errors.New("invalid UTF-8 specifier")
	}
	return string(b)
}
func checksum(data []byte, kind byte) ([]byte, error) {
	switch kind {
	case 0:
		return nil, nil
	case 1:
		h := sha256.Sum256(data)
		return h[:], nil
	case 2:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, xxh3.Hash(data))
		return b, nil
	default:
		return nil, fmt.Errorf("unsupported ESZIP checksum %d", kind)
	}
}
func (c *cursor) hash(data []byte, kind byte) {
	if c.err != nil {
		return
	}
	h, e := checksum(data, kind)
	if e != nil {
		c.err = e
		return
	}
	actual := c.take(len(h))
	if c.err == nil && !bytes.Equal(actual, h) {
		c.err = errors.New("ESZIP checksum mismatch")
	}
}
func (c *cursor) section(kind byte) []byte { b := c.take(c.u32()); c.hash(b, kind); return b }

func Parse(data []byte) (*Archive, error) {
	if len(data) > MaxSize {
		return nil, errors.New("ESZIP exceeds 256 MiB limit")
	}
	c := &cursor{data: data}
	magic := string(c.take(8))
	a := &Archive{}
	switch magic {
	case "ESZIP_V2", "ESZIP2.1":
		a.Checksum = 1
	case "ESZIP2.2", "ESZIP2.3":
		opts := c.take(c.u32())
		if len(opts)%2 != 0 {
			return nil, errors.New("invalid ESZIP options")
		}
		size := -1
		for i := 0; i < len(opts); i += 2 {
			if opts[i] == 0 {
				a.Checksum = opts[i+1]
			}
			if opts[i] == 1 {
				size = int(opts[i+1])
			}
		}
		h, e := checksum(nil, a.Checksum)
		if e != nil {
			return nil, e
		}
		if size >= 0 && size != len(h) {
			return nil, errors.New("invalid checksum size")
		}
		c.hash(opts, a.Checksum)
	default:
		return nil, errors.New("invalid ESZIP magic")
	}
	header := &cursor{data: c.section(a.Checksum)}
	type offsets struct{ src, srcLen, sm, smLen int }
	var positions []offsets
	seen := map[string]bool{}
	for header.pos < len(header.data) && header.err == nil {
		name := header.str()
		if seen[name] {
			return nil, errors.New("duplicate ESZIP specifier")
		}
		seen[name] = true
		m := Module{Specifier: name}
		off := offsets{}
		switch header.u8() {
		case 0:
			off = offsets{header.u32(), header.u32(), header.u32(), header.u32()}
			m.Kind = header.u8()
			if m.Kind > 4 {
				return nil, errors.New("invalid ESZIP module kind")
			}
		case 1:
			m.Redirect = header.str()
		case 2:
			if a.NPMRoots == nil {
				a.NPMRoots = map[string]uint32{}
			}
			a.NPMRoots[name] = uint32(header.u32())
			continue
		default:
			return nil, errors.New("invalid ESZIP header frame")
		}
		a.Modules = append(a.Modules, m)
		positions = append(positions, off)
	}
	if c.err != nil {
		return nil, c.err
	}
	if header.err != nil {
		return nil, header.err
	}
	if magic != "ESZIP_V2" {
		a.NPMSnapshot = c.section(a.Checksum)
	}
	if _, err := a.NPMPackages(); err != nil {
		return nil, err
	}
	sources := c.take(c.u32())
	maps := c.take(c.u32())
	if c.err != nil {
		return nil, c.err
	}
	if c.pos != len(data) {
		return nil, errors.New("unexpected ESZIP trailing data")
	}
	load := func(b []byte, offset, n int) ([]byte, error) {
		if offset == 0 && n == 0 {
			return nil, nil
		}
		if offset > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		part := &cursor{data: b[offset:]}
		v := part.take(n)
		part.hash(v, a.Checksum)
		return v, part.err
	}
	for i, off := range positions {
		var e error
		a.Modules[i].Source, e = load(sources, off.src, off.srcLen)
		if e != nil {
			return nil, e
		}
		a.Modules[i].SourceMap, e = load(maps, off.sm, off.smLen)
		if e != nil {
			return nil, e
		}
	}
	return a, nil
}

func (a *Archive) Marshal() ([]byte, error) {
	var out, header, sources, maps bytes.Buffer
	write32 := func(b *bytes.Buffer, n int) { _ = binary.Write(b, binary.BigEndian, uint32(n)) }
	writeString := func(b *bytes.Buffer, s string) { write32(b, len(s)); b.WriteString(s) }
	hash := func(b []byte) []byte { h, _ := checksum(b, a.Checksum); return h }
	h, err := checksum(nil, a.Checksum)
	if err != nil {
		return nil, err
	}
	opts := []byte{0, a.Checksum, 1, byte(len(h))}
	out.WriteString("ESZIP2.3")
	write32(&out, len(opts))
	out.Write(opts)
	out.Write(hash(opts))
	for _, m := range a.Modules {
		writeString(&header, m.Specifier)
		if m.Redirect != "" {
			header.WriteByte(1)
			writeString(&header, m.Redirect)
			continue
		}
		header.WriteByte(0)
		for _, p := range []struct {
			dst  *bytes.Buffer
			data []byte
		}{{&sources, m.Source}, {&maps, m.SourceMap}} {
			if len(p.data) == 0 {
				write32(&header, 0)
				write32(&header, 0)
			} else {
				write32(&header, p.dst.Len())
				write32(&header, len(p.data))
				p.dst.Write(p.data)
				p.dst.Write(hash(p.data))
			}
		}
		header.WriteByte(m.Kind)
	}
	if _, err := a.NPMPackages(); err != nil {
		return nil, err
	}
	roots := make([]string, 0, len(a.NPMRoots))
	for name := range a.NPMRoots {
		roots = append(roots, name)
	}
	sort.Strings(roots)
	for _, name := range roots {
		writeString(&header, name)
		header.WriteByte(2)
		write32(&header, int(a.NPMRoots[name]))
	}
	write32(&out, header.Len())
	out.Write(header.Bytes())
	out.Write(hash(header.Bytes()))
	write32(&out, len(a.NPMSnapshot))
	out.Write(a.NPMSnapshot)
	out.Write(hash(a.NPMSnapshot))
	write32(&out, sources.Len())
	out.Write(sources.Bytes())
	write32(&out, maps.Len())
	out.Write(maps.Bytes())
	if out.Len() > MaxSize {
		return nil, errors.New("ESZIP exceeds 256 MiB limit")
	}
	return out.Bytes(), nil
}

func safePath(name string) (string, error) {
	if strings.IndexByte(name, 0) >= 0 || strings.Contains(name, "\\") {
		return "", errors.New("invalid ESZIP path")
	}
	u, e := url.Parse(name)
	if e != nil {
		return "", e
	}
	switch u.Scheme {
	case "file":
		name = strings.TrimPrefix(u.Path, "/")
	case "http", "https", "jsr":
		name = "_remote/" + u.Scheme + "/" + u.Host + u.Path
		if u.RawQuery != "" {
			h := sha256.Sum256([]byte(u.RawQuery))
			name += fmt.Sprintf("-%x", h[:8])
		}
	case "":
	default:
		return "", fmt.Errorf("unsupported module scheme %q", u.Scheme)
	}
	name = filepath.Clean(name)
	if name == "." || filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
		return "", errors.New("ESZIP path escapes extraction directory")
	}
	return name, nil
}

// Extract writes into a NEW directory to prevent pre-existing symlink traversal.
// The generated import map resolves absolute remote module specifiers offline.
func (a *Archive) Extract(destination, entry string) (string, error) {
	byonm, err := a.unbundleByonm()
	if err != nil {
		return "", err
	}
	assets, err := a.StaticAssets()
	if err != nil {
		return "", err
	}
	staticKeys := make(map[string]bool, len(assets))
	for _, asset := range assets {
		staticKeys[asset.Specifier] = true
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return "", err
	}
	// Native metadata Entrypoint::Key takes precedence over an explicit entry.
	// The latter is only a fallback for archives without an embedded key.
	for _, module := range a.Modules {
		if module.Specifier == MetadataKey {
			if key, ok := metadataEntrypoint(module.Source); ok {
				entry = key
			}
		}
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return "", err
	}
	paths := map[string]string{}
	if byonm {
		paths, err = a.extractBYONM(destination)
		if err != nil {
			return "", err
		}
	}
	imports := map[string]string{}
	seen := map[string]bool{}
	for _, m := range a.Modules {
		if strings.HasPrefix(m.Specifier, "---") || m.Redirect != "" || staticKeys[m.Specifier] {
			continue
		}
		if byonm && m.Kind == 3 {
			continue
		}
		if len(a.NPMSnapshot) > 0 && (strings.HasPrefix(m.Specifier, "vfs://") || strings.HasPrefix(m.Specifier, "npm:")) {
			continue
		}
		rel, err := safePath(m.Specifier)
		if err != nil {
			return "", err
		}
		if byonm && paths[rel] != "" {
			paths[m.Specifier] = paths[rel]
			imports[m.Specifier] = (&url.URL{Scheme: "file", Path: paths[rel]}).String()
			continue
		}
		if seen[rel] {
			return "", errors.New("ESZIP extraction path collision")
		}
		seen[rel] = true
		p := filepath.Join(destination, rel)
		paths[m.Specifier] = p
		imports[m.Specifier] = (&url.URL{Scheme: "file", Path: p}).String()
		if entry == "" && m.Kind == 0 {
			entry = m.Specifier
		}
		if err = os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return "", err
		}
		source := m.Source
		if len(m.SourceMap) > 0 && m.Kind == 0 {
			// The independent Deno loader needs the ESZIP's separate map restored
			// as an inline map, without adding separately addressable disk files.
			source = append(bytes.Clone(source), []byte("\n//# sourceMappingURL=data:application/json;base64,"+base64.StdEncoding.EncodeToString(m.SourceMap)+"\n")...)
		}
		if err = os.WriteFile(p, source, 0600); err != nil {
			return "", err
		}
	}
	for _, m := range a.Modules {
		if m.Redirect != "" {
			if len(a.NPMSnapshot) > 0 && strings.HasPrefix(m.Specifier, "npm:") && strings.HasPrefix(m.Redirect, "npm:") {
				continue
			}
			target, ok := imports[m.Redirect]
			if !ok {
				return "", errors.New("unresolved ESZIP redirect")
			}
			imports[m.Specifier] = target
		}
	}
	if err := a.extractNPM(destination); err != nil {
		return "", err
	}
	if strings.HasPrefix(entry, "file:///") && paths[entry] == "" {
		suffix := strings.TrimPrefix(entry, "file:///")
		for name, p := range paths {
			if name == suffix || strings.HasSuffix(suffix, "/"+name) {
				entry = name
				_ = p
				break
			}
		}
	}
	resolved := paths[entry]
	if resolved == "" {
		return "", fmt.Errorf("ESZIP entrypoint %q was not found", entry)
	}
	resolver := map[string]any{"imports": imports}
	if byonm {
		resolver, err = a.extractedResolver(destination, imports)
		if err != nil {
			return "", err
		}
	}
	data, _ := json.Marshal(resolver)
	if byonm {
		if _, statErr := os.Lstat(filepath.Join(destination, "import-map.json")); !os.IsNotExist(statErr) {
			return "", fmt.Errorf("BYONM archive collides with private resolver file")
		}
	}
	if err := os.WriteFile(filepath.Join(destination, "import-map.json"), data, 0600); err != nil {
		return "", err
	}
	return resolved, nil
}
