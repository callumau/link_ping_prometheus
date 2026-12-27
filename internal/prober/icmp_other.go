//go:build !linux && !windows

package prober

import (
	"context"
	"errors"
	"net"
)

func platformDialICMP(ctx context.Context, host string) (net.Conn, error) {
	return nil, errors.New("icmp probing is only supported on linux and windows")
}
