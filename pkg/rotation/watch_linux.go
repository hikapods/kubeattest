//go:build linux

package rotation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/hikapods/kubeattest/pkg/identity"
)

// ErrWatchedDirGone is returned by Run when the token's directory goes away,
// which for a projected service-account volume means the pod was deleted.
var ErrWatchedDirGone = errors.New("token directory is gone (volume unmounted or removed)")

// Watcher watches one token's directory, inside one process's mount
// namespace, for kubelet's ..data swap.
type Watcher struct {
	pid        int
	stablePath string
	hostDir    string
	f          *os.File
}

// NewWatcher starts watching the directory that holds stablePath (e.g.
// /var/run/secrets/kubernetes.io/serviceaccount/token) as pid's mount
// namespace sees it. The inotify watch is in place when NewWatcher
// returns, so any rotation after that point is seen by Run.
func NewWatcher(pid int, stablePath string) (*Watcher, error) {
	dir, err := identity.ResolveContainerPath(pid, filepath.Dir(stablePath))
	if err != nil {
		return nil, err
	}
	// The watch is on the directory's inode, so watching it through
	// /proc/<pid>/root works even though the directory lives in another
	// mount namespace.
	hostDir := fmt.Sprintf("/proc/%d/root%s", pid, dir)

	// Non-blocking, so os.NewFile hands the fd to Go's poller: then Close
	// unblocks a pending Read, which is how Run stops on ctx cancellation.
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	if _, err := unix.InotifyAddWatch(fd, hostDir, inMovedTo|inCreate|inDeleteSelf|inUnmount); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("watch %s: %w", hostDir, err)
	}
	return &Watcher{pid: pid, stablePath: stablePath, hostDir: hostDir, f: os.NewFile(uintptr(fd), "inotify")}, nil
}

// Run blocks until ctx is cancelled (returns nil), the watched directory
// goes away (returns ErrWatchedDirGone), or an error occurs. After every
// ..data swap it re-resolves the stable path inside pid's mount namespace
// and calls onRotate with the new real path; an error from onRotate stops
// Run and is returned.
func (w *Watcher) Run(ctx context.Context, onRotate func(resolvedPath string) error) error {
	defer w.f.Close()
	stop := context.AfterFunc(ctx, func() { w.f.Close() })
	defer stop()

	buf := make([]byte, 64*1024)
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read inotify events for %s: %w", w.hostDir, err)
		}
		events, err := parseEvents(buf[:n])
		if err != nil {
			return err
		}
		for _, ev := range events {
			if watchEnded(ev) {
				return ErrWatchedDirGone
			}
			if !isDataSwap(ev) {
				continue
			}
			resolved, err := identity.ResolveContainerPath(w.pid, w.stablePath)
			if err != nil {
				return fmt.Errorf("re-resolve %s after rotation: %w", w.stablePath, err)
			}
			if err := onRotate(resolved); err != nil {
				return err
			}
		}
	}
}
