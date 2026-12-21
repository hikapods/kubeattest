package registry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

func TestPutGetDelete(t *testing.T) {
	r, err := Open(filepath.Join(t.TempDir(), "identities"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, _ := spiffeid.Parse("spiffe://cluster.local/ns/default/agent/summarizer")

	if _, err := r.Get(42); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("Get before Put: err = %v, want ErrNotRegistered", err)
	}
	if err := r.Put(42, id); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := r.Get(42)
	if err != nil || got != id {
		t.Fatalf("Get = %v, %v; want %v", got, err, id)
	}
	if _, err := r.Get(43); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("Get for another cgroup: err = %v, want ErrNotRegistered", err)
	}
	if err := r.Delete(42); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := r.Get(42); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("Get after Delete: err = %v, want ErrNotRegistered", err)
	}
	if err := r.Delete(42); err != nil {
		t.Errorf("second Delete: %v", err)
	}
}

func TestOpenRejectsAccessibleDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identities")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("Open on a 0755 directory succeeded, want a refusal")
	}
}

func TestGetRejectsEntryForAnotherCgroup(t *testing.T) {
	r, err := Open(filepath.Join(t.TempDir(), "identities"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := spiffeid.Parse("spiffe://cluster.local/ns/default/agent/a")
	if err := r.Put(1, id); err != nil {
		t.Fatal(err)
	}
	// A file renamed to another cgroup's name must not be accepted for it.
	if err := os.Rename(r.path(1), r.path(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(2); err == nil {
		t.Error("Get on an entry whose cgroup_id doesn't match its file name succeeded")
	}
}
