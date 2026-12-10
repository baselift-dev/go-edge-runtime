package eszip

import (
	"encoding/binary"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

type VFSFile struct {
	Path, Key    string
	Offset, Size uint64
}
type VFSLink struct{ Path, Target string }
type VFS struct {
	Root        string
	Directories []string
	Files       []VFSFile
	Links       []VFSLink
}

type archivedReader struct{ data []byte }

func (r archivedReader) span(offset, length int) ([]byte, error) {
	if offset < 0 || length < 0 || offset > len(r.data) || length > len(r.data)-offset {
		return nil, fmt.Errorf("rkyv pointer out of bounds")
	}
	return r.data[offset : offset+length], nil
}
func (r archivedReader) vector(offset, width int) (int, int, error) {
	b, err := r.span(offset, 8)
	if err != nil {
		return 0, 0, err
	}
	pos := offset + int(int32(binary.LittleEndian.Uint32(b)))
	align := 4
	if width == 40 {
		align = 8
	}
	if pos%align != 0 {
		return 0, 0, fmt.Errorf("misaligned rkyv vector")
	}
	count := uint64(binary.LittleEndian.Uint32(b[4:]))
	if count > uint64(len(r.data))/uint64(width) {
		return 0, 0, fmt.Errorf("rkyv vector count out of bounds")
	}
	_, err = r.span(pos, int(count)*width)
	return pos, int(count), err
}
func (r archivedReader) text(offset int) (string, error) {
	b, err := r.span(offset, 8)
	if err != nil {
		return "", err
	}
	var text []byte
	if b[7]&0x80 == 0 {
		if b[7] > 7 {
			return "", fmt.Errorf("invalid rkyv inline string")
		}
		text = b[:b[7]]
	} else {
		pos := offset + int(int32(binary.LittleEndian.Uint32(b[4:])))
		text, err = r.span(pos, int(binary.LittleEndian.Uint32(b)))
		if err != nil {
			return "", err
		}
	}
	if !utf8.Valid(text) {
		return "", fmt.Errorf("invalid rkyv string UTF-8")
	}
	return string(text), nil
}
func vfsComponent(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// Native rkyv 0.7 layout: Metadata is repr(C), 120 bytes. VfsEntry's
// discriminant is a byte; directory/link payloads begin at +4, files at +8.
// Every pointer, name, recursion edge and file length is validated before use.
func (a *Archive) VirtualFileSystem() (*VFS, error) {
	var data []byte
	modules := map[string]Module{}
	for _, m := range a.Modules {
		modules[m.Specifier] = m
		if m.Specifier == MetadataKey {
			data = m.Source
		}
	}
	if len(data) < 120 {
		return nil, nil
	}
	r := archivedReader{data: data}
	base := len(data) - 120
	if _, _, err := r.vector(base+44, 8); err != nil {
		return nil, err
	}
	if data[base+52] == 0 {
		return nil, nil
	}
	if data[base+52] != 1 {
		return nil, fmt.Errorf("invalid virtual directory option")
	}
	v := &VFS{}
	active := map[int]bool{}
	visitedEntries := map[int]bool{}
	seen := map[string]bool{}
	var directory func(int, string, int) error
	directory = func(offset int, parent string, depth int) error {
		if depth > 256 || active[offset] {
			return fmt.Errorf("cyclic or excessively nested VFS")
		}
		active[offset] = true
		defer delete(active, offset)
		name, err := r.text(offset)
		if err != nil {
			return err
		}
		if !vfsComponent(name) {
			return fmt.Errorf("invalid VFS directory name %q", name)
		}
		full := path.Join(parent, name)
		if seen[full] {
			return fmt.Errorf("duplicate VFS path %s", full)
		}
		seen[full] = true
		if parent == "" {
			v.Root = full
		}
		v.Directories = append(v.Directories, full)
		entries, count, err := r.vector(offset+8, 40)
		if err != nil {
			return err
		}
		for i := 0; i < count; i++ {
			entry := entries + i*40
			if visitedEntries[entry] {
				return fmt.Errorf("aliased or cyclic VFS entry")
			}
			visitedEntries[entry] = true
			switch data[entry] {
			case 0:
				if err := directory(entry+4, full, depth+1); err != nil {
					return err
				}
			case 1:
				key, err := r.text(entry + 8)
				if err != nil {
					return err
				}
				name, err := r.text(entry + 16)
				if err != nil {
					return err
				}
				if !vfsComponent(name) {
					return fmt.Errorf("invalid VFS file name %q", name)
				}
				p := path.Join(full, name)
				if seen[p] {
					return fmt.Errorf("duplicate VFS path %s", p)
				}
				seen[p] = true
				file := VFSFile{Path: p, Key: key, Offset: binary.LittleEndian.Uint64(data[entry+24:]), Size: binary.LittleEndian.Uint64(data[entry+32:])}
				module, ok := modules[key]
				if !ok || module.Kind != 3 || file.Size != uint64(len(module.Source)) {
					return fmt.Errorf("invalid VFS content for %s", p)
				}
				v.Files = append(v.Files, file)
			case 2:
				name, err := r.text(entry + 4)
				if err != nil {
					return err
				}
				if !vfsComponent(name) {
					return fmt.Errorf("invalid VFS link name %q", name)
				}
				p := path.Join(full, name)
				if seen[p] {
					return fmt.Errorf("duplicate VFS path %s", p)
				}
				seen[p] = true
				parts, count, err := r.vector(entry+12, 8)
				if err != nil {
					return err
				}
				target := v.Root
				for j := 0; j < count; j++ {
					part, err := r.text(parts + j*8)
					if err != nil {
						return err
					}
					if !vfsComponent(part) {
						return fmt.Errorf("invalid VFS link target")
					}
					target = path.Join(target, part)
				}
				v.Links = append(v.Links, VFSLink{Path: p, Target: target})
			default:
				return fmt.Errorf("invalid VFS entry discriminant %d", data[entry])
			}
		}
		return nil
	}
	if err := directory(base+56, "", 0); err != nil {
		return nil, err
	}
	for _, link := range v.Links {
		if !seen[link.Target] {
			return nil, fmt.Errorf("unresolved VFS link %s", link.Path)
		}
	}
	return v, nil
}
