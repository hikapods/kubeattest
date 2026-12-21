//go:build linux

package issuer

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/hikapods/kubeattest/pkg/identity"
)

// PeerFromPidfd identifies the process that connected c, without trusting
// a bare PID.
//
// The obvious approach -- SO_PEERCRED's PID, then /proc/<pid>/cgroup -- has
// the same flaw the exec hook had before task storage: a PID is only a
// number. If the process that connected exits and an unrelated process is
// given its PID, /proc/<pid> describes the newcomer. A client could connect
// from an unregistered cgroup, hand the socket to a child, exit, wait for a
// process in a registered cgroup to take its PID, and then send the request.
//
// SO_PEERPIDFD (Linux 6.5+) returns a pidfd: a reference to the connecting
// process itself, which can't be transferred to a new process. The lookup
// reads the PID from the pidfd, reads that PID's cgroup, and then checks
// the pidfd's process is still alive. While it is alive its PID can't be
// reused, so the cgroup read in between belongs to it. If the connecting
// process has already exited, the kernel refuses to make a pidfd at all
// and the request is denied.
func PeerFromPidfd(c net.Conn) (Peer, error) {
	pidfd, err := peerPidfd(c)
	if err != nil {
		return Peer{}, err
	}
	defer unix.Close(pidfd)

	pid, err := pidfdPID(pidfd)
	if err != nil {
		return Peer{}, err
	}
	cgroupID, err := identity.CgroupIDForPID(pid)
	if err != nil {
		return Peer{}, err
	}
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return Peer{}, fmt.Errorf("connecting process (pid %d) exited during lookup: %w", pid, err)
	}
	return Peer{PID: pid, CgroupID: cgroupID}, nil
}

func peerPidfd(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, fmt.Errorf("not a Unix socket connection: %T", c)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	pidfd := -1
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		pidfd, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return -1, err
	}
	if sockErr != nil {
		// EINVAL here means the connecting process no longer exists.
		return -1, fmt.Errorf("SO_PEERPIDFD (connecting process gone, or kernel older than 6.5): %w", sockErr)
	}
	return pidfd, nil
}

// pidfdPID reads the PID a pidfd refers to from /proc/self/fdinfo. The
// kernel reports -1 once that process has exited.
func pidfdPID(pidfd int) (int, error) {
	f, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v, ok := strings.CutPrefix(sc.Text(), "Pid:")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, err
		}
		if pid <= 0 {
			return 0, errors.New("connecting process has exited")
		}
		return pid, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no Pid: line in pidfd fdinfo")
}
