package eszip

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
)

// Deno 2.1.4 Linux uses the libsui 0.5 ELF footer, not an ELF section table.
// Read only the compiler-owned data section, with a checked size before allocation.
func readStandalone(filename string) ([][]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < 16 {
		return nil, fmt.Errorf("invalid standalone binary")
	}
	var head [4]byte
	if _, err = f.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[:]) != "\x7fELF" {
		return nil, fmt.Errorf("standalone conversion currently requires Linux ELF")
	}
	var footer [12]byte
	if _, err = f.ReadAt(footer[:], st.Size()-12); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(footer[:]) != 0x501e || binary.LittleEndian.Uint32(footer[4:]) != 679 {
		return nil, fmt.Errorf("invalid Deno standalone footer")
	}
	size := int64(binary.LittleEndian.Uint32(footer[8:]))
	if size < 12 || size > MaxSize+12 || size > st.Size() {
		return nil, fmt.Errorf("standalone data size out of bounds")
	}
	data := make([]byte, size-12)
	if _, err = f.ReadAt(data, st.Size()-size); err != nil {
		return nil, err
	}
	return standaloneSections(data)
}

func standaloneSections(data []byte) ([][]byte, error) {
	c := &standaloneCursor{cursor: cursor{data: data}}
	if string(c.take(8)) != "d3n0l4nd" {
		return nil, fmt.Errorf("invalid standalone data magic")
	}
	sections := make([][]byte, 5)
	for i := range sections {
		sections[i] = c.bytes64()
	}
	if c.err != nil {
		return nil, c.err
	}
	if string(c.take(8)) != "d3n0l4nd" || c.pos != len(c.data) {
		return nil, fmt.Errorf("invalid standalone data end")
	}
	return sections, nil
}

type standaloneCursor struct{ cursor }

func (c *standaloneCursor) little32() uint32 {
	b := c.take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}
func (c *standaloneCursor) little64() uint64 {
	b := c.take(8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}
func (c *standaloneCursor) bytes64() []byte {
	n := c.little64()
	if n > uint64(len(c.data)-c.pos) {
		c.err = io.ErrUnexpectedEOF
		return nil
	}
	return c.take(int(n))
}
func (c *standaloneCursor) string32() string { return string(c.take(int(c.little32()))) }

type standaloneOffset struct {
	Offset uint64 `json:"o"`
	Length uint64 `json:"l"`
}
type standaloneFile struct {
	Name   string           `json:"n"`
	Raw    standaloneOffset `json:"o"`
	Module standaloneOffset `json:"m"`
}
type standaloneDirectory struct {
	Name    string `json:"n"`
	Entries []struct {
		Dir     *standaloneDirectory
		File    *standaloneFile
		Symlink *struct {
			Name  string   `json:"n"`
			Parts []string `json:"p"`
		}
	} `json:"e"`
}
type standaloneMetadata struct {
	Entry       string          `json:"entrypoint_key"`
	Workspace   json.RawMessage `json:"workspace_resolver"`
	NodeModules json.RawMessage `json:"node_modules"`
}

func (a *Archive) standaloneVFS(raw, data []byte) (*VFS, map[string][]byte, error) {
	var directory standaloneDirectory
	if err := json.Unmarshal(raw, &directory); err != nil {
		return nil, nil, err
	}
	vfs := &VFS{Root: directory.Name}
	modules := map[string][]byte{}
	seen := map[string]bool{}
	slice := func(o standaloneOffset) ([]byte, error) {
		if o.Offset > uint64(len(data)) || o.Length > uint64(len(data))-o.Offset {
			return nil, fmt.Errorf("standalone file data out of bounds")
		}
		return data[o.Offset : o.Offset+o.Length], nil
	}
	add := func(name string) error {
		if seen[name] {
			return fmt.Errorf("duplicate standalone VFS path")
		}
		seen[name] = true
		return nil
	}
	var total uint64
	var walk func(*standaloneDirectory, string, int) error
	walk = func(dir *standaloneDirectory, parent string, depth int) error {
		if depth > 256 || !vfsComponent(dir.Name) {
			return fmt.Errorf("invalid standalone directory")
		}
		prefix := path.Join(parent, dir.Name)
		if err := add(prefix); err != nil {
			return err
		}
		vfs.Directories = append(vfs.Directories, prefix)
		for _, entry := range dir.Entries {
			count := 0
			if entry.Dir != nil {
				count++
			}
			if entry.File != nil {
				count++
			}
			if entry.Symlink != nil {
				count++
			}
			if count != 1 {
				return fmt.Errorf("invalid standalone VFS entry")
			}
			if entry.Dir != nil {
				if err := walk(entry.Dir, prefix, depth+1); err != nil {
					return err
				}
				continue
			}
			if f := entry.File; f != nil {
				if !vfsComponent(f.Name) {
					return fmt.Errorf("invalid standalone file")
				}
				name := path.Join(prefix, f.Name)
				if err := add(name); err != nil {
					return err
				}
				source, err := slice(f.Module)
				if err != nil {
					return err
				}
				if _, err = slice(f.Raw); err != nil {
					return err
				}
				if uint64(len(source)) > MaxSize-total {
					return fmt.Errorf("standalone VFS exceeds archive limit")
				}
				key := fmt.Sprintf("vfs://%d", len(vfs.Files))
				a.Modules = append(a.Modules, Module{Specifier: key, Kind: 3, Source: bytes.Clone(source)})
				vfs.Files = append(vfs.Files, VFSFile{Path: name, Key: key, Offset: total, Size: uint64(len(source))})
				total += uint64(len(source))
				modules[name] = source
			} else {
				link := entry.Symlink
				if !vfsComponent(link.Name) {
					return fmt.Errorf("invalid standalone symlink")
				}
				name := path.Join(prefix, link.Name)
				if err := add(name); err != nil {
					return err
				}
				target := vfs.Root
				for _, part := range link.Parts {
					if !vfsComponent(part) {
						return fmt.Errorf("invalid standalone symlink target")
					}
					target = path.Join(target, part)
				}
				vfs.Links = append(vfs.Links, VFSLink{Path: name, Target: target})
			}
		}
		return nil
	}
	if err := walk(&directory, "", 0); err != nil {
		return nil, nil, err
	}
	for _, link := range vfs.Links {
		if !seen[link.Target] {
			return nil, nil, fmt.Errorf("unresolved standalone symlink")
		}
	}
	return vfs, modules, nil
}
