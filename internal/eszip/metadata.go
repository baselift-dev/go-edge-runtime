package eszip

import "encoding/binary"

// Minimal native Metadata archive (rkyv 0.7, repr(C), 32-bit relative pointers).
// Layout is pinned to crates/deno_facade/metadata.rs at c662d97. Optional
// resolver/npm/VFS fields are absent; static_asset_specifiers is empty.
// Native Docker round-trip tests must accompany any format change.
func metadata(entry string) []byte {
	start := (len(entry) + 3) &^ 3
	b := make([]byte, start+120)
	copy(b, entry)
	b[start] = 1   // Option::Some
	b[start+4] = 0 // Entrypoint::Key
	binary.LittleEndian.PutUint32(b[start+8:], uint32(len(entry)))
	binary.LittleEndian.PutUint32(b[start+12:], uint32(int32(-start-8)))
	binary.LittleEndian.PutUint32(b[start+44:], uint32(0xffffffd4)) // empty vector points to the prefix boundary
	return b
}

func metadataEntrypoint(data []byte) (string, bool) {
	if len(data) < 120 {
		return "", false
	}
	start := len(data) - 120
	if data[start] != 1 || data[start+4] != 0 {
		return "", false
	}
	str := data[start+8 : start+16]
	if str[7]&0x80 == 0 {
		n := int(str[7])
		if n > 7 {
			return "", false
		}
		return string(str[:n]), true
	}
	n := int(binary.LittleEndian.Uint32(str))
	offset := int(int32(binary.LittleEndian.Uint32(str[4:])))
	pos := start + 8 + offset
	if pos < 0 || n > len(data)-pos {
		return "", false
	}
	return string(data[pos : pos+n]), true
}
