//go:build linux

package prober

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var icmpIDCounter atomic.Uint32

func nextICMPID() uint16 {
	for {
		id := uint16(icmpIDCounter.Add(1))
		if id != 0 {
			return id
		}
	}
}

func zoneToIndex(zone string) (uint32, error) {
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n), nil
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, fmt.Errorf("resolve IPv6 zone %q: %w", zone, err)
	}
	return uint32(iface.Index), nil
}

func platformDialICMP(ctx context.Context, host string) (net.Conn, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for %q", host)
	}
	chosen := addrs[0]
	for _, a := range addrs {
		if a.IP.To4() != nil {
			chosen = a
			break
		}
	}
	ip := chosen.IP
	isV6 := ip.To4() == nil
	af, proto := unix.AF_INET, unix.IPPROTO_ICMP
	if isV6 {
		af, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}

	fd, err := unix.Socket(af, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, proto)
	raw := false
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EPROTONOSUPPORT) {
			fd, err = unix.Socket(af, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, proto)
			raw = true
		}
	}
	if err != nil {
		return nil, err
	}

	var sa unix.Sockaddr
	if !isV6 {
		sa4 := &unix.SockaddrInet4{}
		copy(sa4.Addr[:], ip.To4())
		sa = sa4
	} else {
		sa6 := &unix.SockaddrInet6{}
		copy(sa6.Addr[:], ip.To16())
		if chosen.Zone != "" {
			idx, zerr := zoneToIndex(chosen.Zone)
			if zerr != nil {
				_ = unix.Close(fd)
				return nil, zerr
			}
			sa6.ZoneId = idx
		}
		sa = sa6
	}
	if err := unix.Connect(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "icmp")
	if f == nil {
		_ = unix.Close(fd)
		return nil, errors.New("failed to wrap ICMP socket")
	}
	return &linuxICMPConn{
		f:       f,
		isV6:    isV6,
		raw:     raw,
		id:      nextICMPID(),
		remote:  &net.IPAddr{IP: ip, Zone: chosen.Zone},
		readBuf: make([]byte, MaxDatagramSize+128),
	}, nil
}

type linuxICMPConn struct {
	f      *os.File
	isV6   bool
	raw    bool
	id     uint16
	remote *net.IPAddr

	writeMu  sync.Mutex
	writeBuf []byte
	readMu   sync.Mutex
	readBuf  []byte
}

func (c *linuxICMPConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.readBuf) < MaxDatagramSize+128 {
		c.readBuf = make([]byte, MaxDatagramSize+128)
	}
	for {
		n, err := c.f.Read(c.readBuf)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		payload, ok := parseICMPEchoReply(c.readBuf[:n], c.isV6, c.raw && !c.isV6, c.raw, c.id)
		if !ok {
			continue
		}
		return copy(b, payload), nil
	}
}

func (c *linuxICMPConn) Write(b []byte) (int, error) {
	var seq uint16
	if len(b) >= 16 {
		seq = binary.LittleEndian.Uint16(b[8:10])
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	req := marshalICMPEchoRequest(c.writeBuf, c.isV6, c.id, seq, b)
	c.writeBuf = req
	if _, err := c.f.Write(req); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *linuxICMPConn) Close() error         { return c.f.Close() }
func (c *linuxICMPConn) LocalAddr() net.Addr  { return &net.IPAddr{} }
func (c *linuxICMPConn) RemoteAddr() net.Addr { return c.remote }

func (c *linuxICMPConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *linuxICMPConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *linuxICMPConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }
func (c *linuxICMPConn) SyscallConn() (syscall.RawConn, error) {
	return c.f.SyscallConn()
}
