//go:build !linux

package rotation

import (
	"context"
	"errors"
)

// ErrWatchedDirGone is returned by Run when the token's directory goes away.
var ErrWatchedDirGone = errors.New("token directory is gone (volume unmounted or removed)")

// Watcher is Linux-only (it uses inotify). This stub keeps the rest of the
// module building on other platforms, e.g. for `make test` on macOS.
type Watcher struct{}

func NewWatcher(pid int, stablePath string) (*Watcher, error) {
	return nil, errors.New("watching for token rotation requires Linux (inotify)")
}

func (w *Watcher) Run(ctx context.Context, onRotate func(resolvedPath string) error) error {
	return errors.New("watching for token rotation requires Linux (inotify)")
}
