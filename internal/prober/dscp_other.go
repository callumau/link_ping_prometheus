//go:build !linux

package prober

import (
	"errors"
	"net"
)

// setDSCP is unsupported outside Linux; probes continue unmarked.
func setDSCP(net.Conn, int, net.Addr) error {
	return errors.New("DSCP marking not supported on this platform")
}
