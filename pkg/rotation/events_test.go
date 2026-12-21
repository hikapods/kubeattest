package rotation

import (
	"encoding/binary"
	"testing"
)

// record builds one raw inotify record the way the kernel lays it out:
// a 16-byte header, then the name NUL-padded to nameLen bytes (the kernel
// pads to a multiple of sizeof(struct inotify_event)).
func record(mask uint32, name string, nameLen int) []byte {
	b := make([]byte, inotifyHeaderSize+nameLen)
	binary.LittleEndian.PutUint32(b[0:], 1) // wd
	binary.LittleEndian.PutUint32(b[4:], mask)
	binary.LittleEndian.PutUint32(b[8:], 0) // cookie
	binary.LittleEndian.PutUint32(b[12:], uint32(nameLen))
	copy(b[inotifyHeaderSize:], name)
	return b
}

func TestParseEventsKubeletRotationSequence(t *testing.T) {
	// The order kubelet's atomic writer produces in the token directory:
	// new timestamped dir, temp symlink, rename over ..data.
	var buf []byte
	buf = append(buf, record(inCreate|0x40000000, "..2026_01_01_01_00_00.000000002", 32)...) // IN_ISDIR
	buf = append(buf, record(inCreate, "..data_tmp", 16)...)
	buf = append(buf, record(inMovedTo, "..data", 16)...)

	evs, err := parseEvents(buf)
	if err != nil {
		t.Fatalf("parseEvents: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(evs), evs)
	}
	wantNames := []string{"..2026_01_01_01_00_00.000000002", "..data_tmp", "..data"}
	for i, ev := range evs {
		if ev.name != wantNames[i] {
			t.Errorf("event %d name = %q, want %q", i, ev.name, wantNames[i])
		}
	}

	var swaps int
	for _, ev := range evs {
		if isDataSwap(ev) {
			swaps++
		}
	}
	if swaps != 1 {
		t.Errorf("isDataSwap matched %d events, want exactly 1 (the rename onto ..data)", swaps)
	}
}

func TestParseEventsNoName(t *testing.T) {
	// Events about the watched directory itself carry no name.
	evs, err := parseEvents(record(inIgnored, "", 0))
	if err != nil {
		t.Fatalf("parseEvents: %v", err)
	}
	if len(evs) != 1 || evs[0].name != "" || !watchEnded(evs[0]) {
		t.Errorf("got %+v, want one nameless event that ends the watch", evs)
	}
}

func TestParseEventsRejectsTruncatedRecords(t *testing.T) {
	full := record(inMovedTo, "..data", 16)
	for _, cut := range []int{3, inotifyHeaderSize - 1, inotifyHeaderSize + 4} {
		if _, err := parseEvents(full[:cut]); err == nil {
			t.Errorf("parseEvents on a record cut to %d bytes: want an error, got nil", cut)
		}
	}
}

func TestIsDataSwapIgnoresOtherNames(t *testing.T) {
	for _, ev := range []event{
		{mask: inMovedTo, name: "..data_tmp"},
		{mask: inMovedTo, name: "token"},
		{mask: inDeleteSelf, name: "..data"},
	} {
		if isDataSwap(ev) {
			t.Errorf("isDataSwap(%+v) = true, want false", ev)
		}
	}
}
