package eszip

import (
	"encoding/binary"
	"fmt"
	"path"
	"sort"
	"strings"
)

type archiveString struct {
	value  string
	offset int
}
type archiveDirectory struct {
	name          archiveString
	offset, count int
}
type vfsTree struct {
	name     string
	file     *VFSFile
	link     *VFSLink
	children map[string]*vfsTree
}
type metadataWriter struct{ data []byte }

func (w *metadataWriter) string(value string) archiveString {
	r := archiveString{value: value, offset: len(w.data)}
	if len(value) > 7 {
		w.data = append(w.data, []byte(value)...)
	}
	return r
}
func (w *metadataWriter) putString(offset int, value archiveString) {
	if len(value.value) <= 7 {
		copy(w.data[offset:offset+7], value.value)
		w.data[offset+7] = byte(len(value.value))
		return
	}
	binary.LittleEndian.PutUint32(w.data[offset:], uint32(len(value.value)))
	binary.LittleEndian.PutUint32(w.data[offset+4:], uint32(int32(value.offset-offset)))
}
func (w *metadataWriter) alloc(size, align int) int {
	for len(w.data)%align != 0 {
		w.data = append(w.data, 0)
	}
	offset := len(w.data)
	w.data = append(w.data, make([]byte, size)...)
	return offset
}
func (w *metadataWriter) putVector(offset, position, count int) {
	binary.LittleEndian.PutUint32(w.data[offset:], uint32(int32(position-offset)))
	binary.LittleEndian.PutUint32(w.data[offset+4:], uint32(count))
}
func (w *metadataWriter) directory(node *vfsTree) archiveDirectory {
	dir := archiveDirectory{name: w.string(node.name), count: len(node.children)}
	names := make([]string, 0, len(node.children))
	for name := range node.children {
		names = append(names, name)
	}
	sort.Strings(names)
	type item struct {
		dir                  archiveDirectory
		file                 *VFSFile
		key, name            archiveString
		link                 *VFSLink
		linkParts, linkCount int
	}
	items := make([]item, 0, len(names))
	for _, name := range names {
		child := node.children[name]
		if child.link != nil {
			name := w.string(child.name)
			refs := []archiveString{}
			// Link targets are workspace-root-relative component vectors.
			targetParts := strings.Split(child.link.Target, "/")[1:]
			for _, part := range targetParts {
				refs = append(refs, w.string(part))
			}
			pos := w.alloc(len(refs)*8, 4)
			for i, ref := range refs {
				w.putString(pos+i*8, ref)
			}
			items = append(items, item{link: child.link, name: name, linkParts: pos, linkCount: len(refs)})
		} else if child.file == nil {
			items = append(items, item{dir: w.directory(child)})
		} else {
			items = append(items, item{file: child.file, key: w.string(child.file.Key), name: w.string(child.name)})
		}
	}
	dir.offset = w.alloc(len(items)*40, 8)
	for i, item := range items {
		offset := dir.offset + i*40
		if item.link != nil {
			w.data[offset] = 2
			w.putString(offset+4, item.name)
			w.putVector(offset+12, item.linkParts, item.linkCount)
		} else if item.file == nil {
			w.putString(offset+4, item.dir.name)
			w.putVector(offset+12, item.dir.offset, item.dir.count)
		} else {
			w.data[offset] = 1
			w.putString(offset+8, item.key)
			w.putString(offset+16, item.name)
			binary.LittleEndian.PutUint64(w.data[offset+24:], item.file.Offset)
			binary.LittleEndian.PutUint64(w.data[offset+32:], item.file.Size)
		}
	}
	return dir
}

func metadataWithVFS(entry string, vfs *VFS) ([]byte, error) {
	return metadataWithAssets(entry, vfs, nil)
}

func metadataWithAssets(entry string, vfs *VFS, assets []string) ([]byte, error) {
	return metadataWithResolver(entry, vfs, assets, nil, nil)
}
func metadataWithResolver(entry string, vfs *VFS, assets []string, workspace, nodeModulesJSON []byte) ([]byte, error) {
	if vfs == nil && len(assets) == 0 && workspace == nil && nodeModulesJSON == nil {
		return metadata(entry), nil
	}
	hasVFS := vfs != nil
	if vfs == nil {
		vfs = &VFS{Root: "node_modules"}
	}
	root := &vfsTree{name: vfs.Root, children: map[string]*vfsTree{}}
	if !vfsComponent(root.name) {
		return nil, fmt.Errorf("invalid VFS root")
	}
	add := func(full string, file *VFSFile, link *VFSLink) error {
		if full == root.name {
			return nil
		}
		if !strings.HasPrefix(full, root.name+"/") {
			return fmt.Errorf("VFS path outside root")
		}
		parts := strings.Split(strings.TrimPrefix(full, root.name+"/"), "/")
		node := root
		for i, name := range parts {
			if !vfsComponent(name) {
				return fmt.Errorf("invalid VFS path")
			}
			child := node.children[name]
			if child == nil {
				child = &vfsTree{name: name, children: map[string]*vfsTree{}}
				node.children[name] = child
			}
			if child.file != nil || child.link != nil {
				return fmt.Errorf("duplicate VFS file %s", full)
			}
			if i == len(parts)-1 && (file != nil || link != nil) {
				if len(child.children) > 0 {
					return fmt.Errorf("VFS file/directory collision")
				}
				child.file, child.link = file, link
			}
			node = child
		}
		return nil
	}
	for _, dir := range vfs.Directories {
		if err := add(path.Clean(dir), nil, nil); err != nil {
			return nil, err
		}
	}
	for i := range vfs.Files {
		if err := add(vfs.Files[i].Path, &vfs.Files[i], nil); err != nil {
			return nil, err
		}
	}
	for i := range vfs.Links {
		link := &vfs.Links[i]
		if !strings.HasPrefix(link.Target, vfs.Root+"/") {
			return nil, fmt.Errorf("VFS link target outside root")
		}
		for _, part := range strings.Split(link.Target, "/") {
			if !vfsComponent(part) {
				return nil, fmt.Errorf("invalid VFS link target")
			}
		}
		if err := add(link.Path, nil, link); err != nil {
			return nil, err
		}
	}
	w := &metadataWriter{}
	entryRef := w.string(entry)
	// rkyv validates fields in declaration order and advances each subtree.
	// Workspace payload must precede static/VFS payloads, including empty vectors.
	workspacePos := len(w.data)
	w.data = append(w.data, workspace...)
	assetRefs := make([]archiveString, len(assets))
	for i, asset := range assets {
		assetRefs[i] = w.string(asset)
	}
	staticBoundary := w.alloc(len(assets)*8, 4) // even empty Vec<ArchivedString> must be aligned
	for i, ref := range assetRefs {
		w.putString(staticBoundary+i*8, ref)
	}
	var dir archiveDirectory
	var nodeModules []byte
	nodePos := 0
	if hasVFS {
		dir = w.directory(root)
		nodeModules = nodeModulesJSON
		if nodeModules == nil {
			nodeModules = []byte(`{"Managed":{"node_modules_dir":null}}`)
		}
		nodePos = len(w.data)
		w.data = append(w.data, nodeModules...)
	}
	base := w.alloc(120, 8)
	w.data[base] = 1
	w.putString(base+8, entryRef)
	w.putVector(base+44, staticBoundary, len(assets))
	if workspace != nil {
		w.data[base+16] = 1
		w.putVector(base+20, workspacePos, len(workspace))
	}
	if hasVFS {
		w.data[base+52] = 1
		w.putString(base+56, dir.name)
		w.putVector(base+64, dir.offset, dir.count)
		w.data[base+108] = 1
		w.putVector(base+112, nodePos, len(nodeModules))
	}
	return w.data, nil
}
