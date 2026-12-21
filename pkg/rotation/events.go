// Package rotation keeps a registered policy pointing at the current
// service-account token when kubelet rotates it.
//
// kubelet's "atomic writer" rotates a projected token by writing the new
// token into a fresh timestamped directory, pointing a temporary
// "..data_tmp" symlink at it, and renaming that over "..data". The token
// kubeattest protects is identified by inode, so after a rotation the
// registered inode is the old, deleted file and the new token is
// unprotected. The watcher notices the "..data" rename (an inotify
// IN_MOVED_TO event on the token's directory) and re-registers.
//
// This file holds the platform-independent part, decoding raw inotify
// records, so it can be unit-tested anywhere. watch_linux.go does the
// watching.
package rotation

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// inotify event mask bits, from linux/inotify.h. Defined here, not taken
// from golang.org/x/sys/unix, so this file builds and tests on any OS.
const (
	inMovedTo    = 0x00000080
	inCreate     = 0x00000100
	inDeleteSelf = 0x00000400
	inUnmount    = 0x00002000
	inIgnored    = 0x00008000
)

// inotifyHeaderSize is sizeof(struct inotify_event) without its name:
// int wd, uint32 mask, uint32 cookie, uint32 len.
const inotifyHeaderSize = 16

type event struct {
	mask uint32
	name string
}

// parseEvents decodes a buffer filled by read(2) on an inotify fd. Each
// record is a 16-byte header followed by a name of `len` bytes, NUL-padded.
func parseEvents(buf []byte) ([]event, error) {
	var events []event
	for off := 0; off < len(buf); {
		if len(buf)-off < inotifyHeaderSize {
			return events, fmt.Errorf("truncated inotify record header at offset %d", off)
		}
		mask := binary.LittleEndian.Uint32(buf[off+4:])
		nameLen := int(binary.LittleEndian.Uint32(buf[off+12:]))
		start := off + inotifyHeaderSize
		if len(buf)-start < nameLen {
			return events, fmt.Errorf("truncated inotify record name at offset %d", off)
		}
		name := buf[start : start+nameLen]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		events = append(events, event{mask: mask, name: string(name)})
		off = start + nameLen
	}
	return events, nil
}

// isDataSwap reports whether ev is kubelet pointing "..data" at a new
// timestamped directory: a rename onto "..data", or (for writers that
// don't use rename) a fresh "..data" being created.
func isDataSwap(ev event) bool {
	return ev.name == "..data" && ev.mask&(inMovedTo|inCreate) != 0
}

// watchEnded reports whether ev means the watched directory is gone: the
// volume was unmounted (pod deleted) or the directory itself removed.
func watchEnded(ev event) bool {
	return ev.mask&(inIgnored|inUnmount|inDeleteSelf) != 0
}
