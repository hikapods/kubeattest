// Package registry maps a cgroup (one container) to the SPIFFE ID the
// issuer will put in certificates for processes in it.
//
// `kubeattest register --spiffe-id` writes an entry and the issuer reads it
// for each request. Entries are one small JSON file per cgroup ID in a
// directory that must be root-only (0700) and must never be mounted into a
// pod: whoever can write it can choose any identity in the trust domain.
// Open refuses a directory that is group- or world-accessible.
package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

// DefaultDir is where kubeattest keeps the registry on a node.
const DefaultDir = "/var/lib/kubeattest/identities"

// ErrNotRegistered means no identity is registered for a cgroup.
var ErrNotRegistered = errors.New("no identity registered for this cgroup")

// Registry is a directory of cgroup -> SPIFFE ID entries.
type Registry struct{ dir string }

type entry struct {
	CgroupID     uint64    `json:"cgroup_id"`
	SPIFFEID     string    `json:"spiffe_id"`
	RegisteredAt time.Time `json:"registered_at"`
}

// Open opens (creating if needed, mode 0700) the registry at dir.
func Open(dir string) (*Registry, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %o; the identity registry must not be group- or world-accessible", dir, info.Mode().Perm())
	}
	return &Registry{dir: dir}, nil
}

func (r *Registry) path(cgroupID uint64) string {
	return filepath.Join(r.dir, strconv.FormatUint(cgroupID, 10)+".json")
}

// Put registers id for cgroupID, replacing any previous entry.
func (r *Registry) Put(cgroupID uint64, id spiffeid.ID) error {
	if id.IsZero() {
		return errors.New("refusing to register an empty SPIFFE ID")
	}
	data, err := json.Marshal(entry{CgroupID: cgroupID, SPIFFEID: id.String(), RegisteredAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.dir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.path(cgroupID))
}

// Get returns the SPIFFE ID registered for cgroupID, or ErrNotRegistered.
func (r *Registry) Get(cgroupID uint64) (spiffeid.ID, error) {
	data, err := os.ReadFile(r.path(cgroupID))
	if errors.Is(err, os.ErrNotExist) {
		return spiffeid.ID{}, ErrNotRegistered
	}
	if err != nil {
		return spiffeid.ID{}, err
	}
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return spiffeid.ID{}, fmt.Errorf("registry entry for cgroup %d: %w", cgroupID, err)
	}
	if e.CgroupID != cgroupID {
		return spiffeid.ID{}, fmt.Errorf("registry entry %s names cgroup %d", r.path(cgroupID), e.CgroupID)
	}
	return spiffeid.Parse(e.SPIFFEID)
}

// Delete removes cgroupID's entry. Deleting a missing entry is not an error.
func (r *Registry) Delete(cgroupID uint64) error {
	err := os.Remove(r.path(cgroupID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
