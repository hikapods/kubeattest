//go:build !linux

package issuer

import (
	"errors"
	"net"
)

// PeerFromPidfd needs Linux's SO_PEERPIDFD.
func PeerFromPidfd(net.Conn) (Peer, error) {
	return Peer{}, errors.New("identifying socket peers requires Linux 6.5+")
}
