package enforcer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// PinDir is where policy_map is pinned on the BPF virtual filesystem.
// Pinning matters because `kubeattest register` runs as a separate,
// short-lived process from the long-running `kubeattest run`: without
// pinning, each process's own bpf2go load creates its own independent copy
// of the map, so policy written by `register` would never be seen by the
// hooks the already-running `run` process attached. This was a real bug,
// found by actually running both commands against each other, not a
// hypothetical -- see the commit that introduced pinning.
const PinDir = "/sys/fs/bpf/kubeattest"

func mapOptions() *ebpf.CollectionOptions {
	return &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: PinDir},
	}
}

// Enforcer owns the loaded BPF objects and the two LSM hook attachments for
// kubeattest's v1 enforcement (bpf/enforcer.bpf.c: check_exec and
// check_file_open). Call LoadAndAttach to construct one; Close releases
// everything -- the links, the maps, the ring buffer reader.
type Enforcer struct {
	objs      enforcerObjects
	execLink  link.Link
	openLink  link.Link
	ringbufRd *ringbuf.Reader
}

// LoadAndAttach loads the compiled BPF objects (see gen.go) and attaches
// both LSM programs. On any failure it cleans up whatever it already
// attached before returning the error -- a partially-attached Enforcer is
// never handed back to the caller. This is the only thing that should be
// running long-term (`kubeattest run`); RegisterPolicy, used by the
// separate, short-lived `kubeattest register`, does not go through this.
func LoadAndAttach() (*Enforcer, error) {
	if err := os.MkdirAll(PinDir, 0o700); err != nil {
		return nil, fmt.Errorf("create bpffs pin directory %s: %w", PinDir, err)
	}

	e := &Enforcer{}

	if err := loadEnforcerObjects(&e.objs, mapOptions()); err != nil {
		if errors.Is(err, ebpf.ErrMapIncompatible) {
			// A policy_map pinned by an older build with a different
			// struct policy_value layout. Its entries can't be reused, and
			// silently replacing a pin another process may hold is not
			// this function's call to make.
			return nil, fmt.Errorf("load BPF objects: the pinned %s was created by a build with a different policy layout; remove it (sudo rm %s) and re-register policy: %w",
				filepath.Join(PinDir, "policy_map"), filepath.Join(PinDir, "policy_map"), err)
		}
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}

	execLink, err := link.AttachLSM(link.LSMOptions{Program: e.objs.CheckExec})
	if err != nil {
		e.objs.Close()
		return nil, fmt.Errorf("attach check_exec to bprm_check_security: %w", err)
	}
	e.execLink = execLink

	openLink, err := link.AttachLSM(link.LSMOptions{Program: e.objs.CheckFileOpen})
	if err != nil {
		e.execLink.Close()
		e.objs.Close()
		return nil, fmt.Errorf("attach check_file_open to file_open: %w", err)
	}
	e.openLink = openLink

	rd, err := ringbuf.NewReader(e.objs.Events)
	if err != nil {
		e.openLink.Close()
		e.execLink.Close()
		e.objs.Close()
		return nil, fmt.Errorf("open events ring buffer reader: %w", err)
	}
	e.ringbufRd = rd

	return e, nil
}

// RegisterPolicy writes cgroupID's policy_map entry: within that cgroup,
// only the binary identified by p.BinaryDev/p.BinaryIno may open the token
// file identified by p.TokenDev/p.TokenIno. p.TokenPath and p.SHA256 are
// recorded for audit/reporting only (see policy.go).
//
// This opens the map pinned by an already-running LoadAndAttach (i.e.
// `kubeattest run` must already be up) rather than loading its own copy of
// the BPF objects -- it has no need to load programs or attach hooks just
// to write one map entry, and loading a second, unpinned copy of the map
// would silently write policy the real, already-attached hooks never see.
func RegisterPolicy(cgroupID uint64, p Policy) error {
	v, err := BuildPolicyValue(p)
	if err != nil {
		return fmt.Errorf("build policy value: %w", err)
	}
	encoded, err := EncodePolicyValue(v)
	if err != nil {
		return err
	}

	m, err := ebpf.LoadPinnedMap(filepath.Join(PinDir, "policy_map"), nil)
	if err != nil {
		return fmt.Errorf("open pinned policy_map at %s (is `kubeattest run` already running?): %w", PinDir, err)
	}
	defer m.Close()

	// cgroupID is passed directly as a fixed-size Go value (cilium/ebpf
	// encodes it using the host's native byte order, which matches
	// byteOrder in policy.go on the little-endian targets this project
	// supports); encoded is already a raw byte slice of exactly the
	// value size the map expects.
	if err := m.Put(cgroupID, encoded); err != nil {
		return fmt.Errorf("write policy_map[%d]: %w", cgroupID, err)
	}
	return nil
}

// UnregisterPolicy removes cgroupID's policy_map entry, if there is one.
// Like RegisterPolicy, it needs `kubeattest run` to have pinned the map.
func UnregisterPolicy(cgroupID uint64) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinDir, "policy_map"), nil)
	if err != nil {
		return fmt.Errorf("open pinned policy_map at %s (is `kubeattest run` already running?): %w", PinDir, err)
	}
	defer m.Close()
	if err := m.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete policy_map[%d]: %w", cgroupID, err)
	}
	return nil
}

// Events returns a channel of decoded audit events, one per record read
// from the ring buffer. The channel is closed when the Enforcer is closed
// or the underlying reader hits an unrecoverable error; callers should
// range over it rather than assume it stays open forever.
func (e *Enforcer) Events() <-chan AuditEvent {
	out := make(chan AuditEvent)
	go func() {
		defer close(out)
		for {
			record, err := e.ringbufRd.Read()
			if err != nil {
				return // reader closed (Close() was called) or a fatal read error
			}
			event, err := DecodeAuditEvent(record.RawSample)
			if err != nil {
				continue // malformed record; skip rather than crash the reader goroutine
			}
			out <- event
		}
	}()
	return out
}

// Close detaches both LSM hooks and releases the ring buffer reader and BPF
// objects, in reverse order of acquisition. It is safe to call once; the
// returned error, if any, is the first failure encountered, but Close
// always attempts every step regardless.
func (e *Enforcer) Close() error {
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if e.ringbufRd != nil {
		record(e.ringbufRd.Close())
	}
	if e.openLink != nil {
		record(e.openLink.Close())
	}
	if e.execLink != nil {
		record(e.execLink.Close())
	}
	record(e.objs.Close())

	return firstErr
}
