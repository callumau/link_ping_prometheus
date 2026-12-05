//go:build !linux && !windows

package prober

import (
	"errors"
	"net"
)

// setDontFragment is unsupported outside Linux and Windows; runMTUSweep then
// disables itself with a one-time warning.
func setDontFragment(net.Conn) error {
	return errors.New("DF probing not supported on this platform")
}
