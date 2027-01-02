//go:build windows

package prober

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile    = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle   = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2     = modIphlpapi.NewProc("IcmpSendEcho2")
	procIcmpParseReplies  = modIphlpapi.NewProc("IcmpParseReplies")
	procIcmp6CreateFile   = modIphlpapi.NewProc("Icmp6CreateFile")
	procIcmp6SendEcho2    = modIphlpapi.NewProc("Icmp6SendEcho2")
	procIcmp6ParseReplies = modIphlpapi.NewProc("Icmp6ParseReplies")
)

type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

type sockaddrIn6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

type ipv6AddressEx struct {
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

type icmpv6Reply struct {
	Address       ipv6AddressEx
	Status        uint32
	RoundTripTime uint32
	Data          [1]byte
}

// windowsICMPMaxInFlight bounds concurrent in-flight async ICMP calls; Write
// waits for a slot bounded by the write deadline / Close instead of failing.
const windowsICMPMaxInFlight = 64

// windowsICMPReplyPool reuses reply buffers for ICMP sends; a buffer is put back
// only after the parse/extraction finished on a completed I/O path.
var windowsICMPReplyPool = sync.Pool{New: func() any {
	b := make([]byte, MaxDatagramSize+256)
	return &b
}}

func zoneID(zone string) (uint32, error) {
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

	// Startup smoke check: verify the ICMP API is available at dial time.
	// Each send opens its own dedicated handle below.
	var smoke uintptr
	if !isV6 {
		r1, _, callErr := procIcmpCreateFile.Call()
		if r1 == 0 || windows.Handle(r1) == windows.InvalidHandle {
			if callErr != nil {
				return nil, fmt.Errorf("IcmpCreateFile: %w", callErr)
			}
			return nil, errors.New("IcmpCreateFile failed")
		}
		smoke = r1
	} else {
		r1, _, callErr := procIcmp6CreateFile.Call()
		if r1 == 0 || windows.Handle(r1) == windows.InvalidHandle {
			if callErr != nil {
				return nil, fmt.Errorf("Icmp6CreateFile: %w", callErr)
			}
			return nil, errors.New("Icmp6CreateFile failed")
		}
		smoke = r1
	}
	_, _, _ = procIcmpCloseHandle.Call(smoke)

	c := &windowsICMPConn{
		isV6:     isV6,
		remote:   &net.IPAddr{IP: ip, Zone: chosen.Zone},
		replyCh:  make(chan []byte, maxPendingWindow),
		closed:   make(chan struct{}),
		readWake: make(chan struct{}),
		writeSem: make(chan struct{}, windowsICMPMaxInFlight),
	}
	c.refCount.Store(1)
	if !isV6 {
		c.ip4 = binary.LittleEndian.Uint32(ip.To4())
	} else {
		c.ip6.Family = uint16(windows.AF_INET6)
		copy(c.ip6.Addr[:], ip.To16())
		if chosen.Zone != "" {
			idx, zerr := zoneID(chosen.Zone)
			if zerr != nil {
				return nil, zerr
			}
			c.ip6.ScopeID = idx
		}
	}
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}
	c.closeEv = closeEv
	return c, nil
}

func (c *windowsICMPConn) releaseRef() {
	if c.refCount.Add(-1) == 0 && c.closeEv != 0 {
		_ = windows.CloseHandle(c.closeEv)
	}
}

type windowsICMPConn struct {
	isV6    bool
	ip4     uint32
	ip6     sockaddrIn6
	remote  *net.IPAddr
	replyCh chan []byte
	closed  chan struct{}

	stateMu   sync.Mutex
	closeOnce sync.Once
	closeEv   windows.Handle
	refCount  atomic.Int32
	writeSem  chan struct{}

	readWakeMu sync.Mutex
	readWake   chan struct{}

	readDeadline  atomic.Pointer[time.Time]
	writeDeadline atomic.Pointer[time.Time]
}

func (c *windowsICMPConn) writeTimeoutMs() uint32 {
	timeout := time.Second
	if dl := c.writeDeadline.Load(); dl != nil {
		timeout = time.Until(*dl)
		if timeout < 100*time.Millisecond {
			timeout = 100 * time.Millisecond
		}
	}
	const maxMs = math.MaxUint32 - 1
	ms := timeout / time.Millisecond
	if ms < 1 {
		ms = 1
	}
	if ms > time.Duration(maxMs) {
		return uint32(maxMs)
	}
	return uint32(ms)
}

func (c *windowsICMPConn) send(h uintptr, ev windows.Handle, payload []byte, timeoutMs uint32) {
	defer c.releaseRef()
	defer func() { <-c.writeSem }()
	defer windows.CloseHandle(ev)
	closeHandle := func() {
		if h != 0 {
			_, _, _ = procIcmpCloseHandle.Call(h)
			h = 0
		}
	}
	defer closeHandle()

	var reqPtr uintptr
	if len(payload) > 0 {
		reqPtr = uintptr(unsafe.Pointer(&payload[0]))
	}

	if !c.isV6 {
		replySize := int(unsafe.Sizeof(icmpEchoReply{})) + len(payload) + 64
		var (
			replyBuf    []byte
			replyPooled *[]byte
		)
		if replySize <= MaxDatagramSize+256 {
			replyPooled = windowsICMPReplyPool.Get().(*[]byte)
			replyBuf = (*replyPooled)[:replySize]
		} else {
			replyBuf = make([]byte, replySize)
		}
		ioFinished := false
		if replyPooled != nil {
			defer func() {
				if ioFinished {
					windowsICMPReplyPool.Put(replyPooled)
				}
			}()
		}
		r1, _, callErr := procIcmpSendEcho2.Call(
			h,
			uintptr(ev),
			0,
			0,
			uintptr(c.ip4),
			reqPtr,
			uintptr(len(payload)),
			0,
			uintptr(unsafe.Pointer(&replyBuf[0])),
			uintptr(replySize),
			uintptr(timeoutMs),
		)
		var n uintptr
		if r1 == 0 && errors.Is(callErr, windows.ERROR_IO_PENDING) {
			waitRes, _ := windows.WaitForMultipleObjects([]windows.Handle{ev, c.closeEv}, false, timeoutMs)
			if waitRes != windows.WAIT_OBJECT_0 {
				closeHandle()
				runtime.KeepAlive(payload)
				runtime.KeepAlive(replyBuf)
				return
			}
			n, _, _ = procIcmpParseReplies.Call(
				uintptr(unsafe.Pointer(&replyBuf[0])),
				uintptr(replySize),
			)
			ioFinished = true
		} else if r1 > 0 {
			n, _, _ = procIcmpParseReplies.Call(
				uintptr(unsafe.Pointer(&replyBuf[0])),
				uintptr(replySize),
			)
			ioFinished = true
		} else {
			closeHandle()
			runtime.KeepAlive(payload)
			runtime.KeepAlive(replyBuf)
			return
		}
		closeHandle()
		runtime.KeepAlive(payload)
		runtime.KeepAlive(replyBuf)
		runtime.KeepAlive(c)
		if n == 0 {
			return
		}
		reply := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
		if reply.Status != 0 || reply.DataSize == 0 {
			return
		}
		basePtr := uintptr(unsafe.Pointer(&replyBuf[0]))
		off := int(unsafe.Sizeof(icmpEchoReply{}))
		if dp := reply.Data; dp >= basePtr && dp < basePtr+uintptr(len(replyBuf)) {
			off = int(dp - basePtr)
		}
		size := int(reply.DataSize)
		if off < 0 || off > len(replyBuf) {
			return
		}
		if size > len(replyBuf)-off {
			size = len(replyBuf) - off
		}
		if size <= 0 {
			return
		}
		data := make([]byte, size)
		copy(data, replyBuf[off:off+size])
		c.deliver(data)
		return
	}

	src := sockaddrIn6{Family: uint16(windows.AF_INET6)}
	dst := c.ip6
	replySize := int(unsafe.Sizeof(icmpv6Reply{})) + len(payload) + 64
	var (
		replyBuf    []byte
		replyPooled *[]byte
	)
	if replySize <= MaxDatagramSize+256 {
		replyPooled = windowsICMPReplyPool.Get().(*[]byte)
		replyBuf = (*replyPooled)[:replySize]
	} else {
		replyBuf = make([]byte, replySize)
	}
	ioFinished := false
	if replyPooled != nil {
		defer func() {
			if ioFinished {
				windowsICMPReplyPool.Put(replyPooled)
			}
		}()
	}
	r1, _, callErr := procIcmp6SendEcho2.Call(
		h,
		uintptr(ev),
		0,
		0,
		uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&dst)),
		reqPtr,
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(replySize),
		uintptr(timeoutMs),
	)
	var n uintptr
	if r1 == 0 && errors.Is(callErr, windows.ERROR_IO_PENDING) {
		waitRes, _ := windows.WaitForMultipleObjects([]windows.Handle{ev, c.closeEv}, false, timeoutMs)
		if waitRes != windows.WAIT_OBJECT_0 {
			closeHandle()
			runtime.KeepAlive(payload)
			runtime.KeepAlive(replyBuf)
			runtime.KeepAlive(&src)
			runtime.KeepAlive(&dst)
			return
		}
		n, _, _ = procIcmp6ParseReplies.Call(
			uintptr(unsafe.Pointer(&replyBuf[0])),
			uintptr(replySize),
		)
		ioFinished = true
	} else if r1 > 0 {
		n, _, _ = procIcmp6ParseReplies.Call(
			uintptr(unsafe.Pointer(&replyBuf[0])),
			uintptr(replySize),
		)
		ioFinished = true
	} else {
		closeHandle()
		runtime.KeepAlive(payload)
		runtime.KeepAlive(replyBuf)
		runtime.KeepAlive(&src)
		runtime.KeepAlive(&dst)
		return
	}
	closeHandle()
	runtime.KeepAlive(payload)
	runtime.KeepAlive(replyBuf)
	runtime.KeepAlive(&src)
	runtime.KeepAlive(&dst)
	runtime.KeepAlive(c)
	if n == 0 {
		return
	}
	reply := (*icmpv6Reply)(unsafe.Pointer(&replyBuf[0]))
	if reply.Status != 0 {
		return
	}
	off := int(unsafe.Offsetof(icmpv6Reply{}.Data))
	size := len(payload)
	if off+size > len(replyBuf) {
		size = len(replyBuf) - off
	}
	if size <= 0 {
		return
	}
	data := make([]byte, size)
	copy(data, replyBuf[off:off+size])
	c.deliver(data)
}

func (c *windowsICMPConn) deliver(data []byte) {
	select {
	case c.replyCh <- data:
	case <-c.closed:
	default:
	}
}

func (c *windowsICMPConn) Write(b []byte) (int, error) {
	payload := make([]byte, len(b))
	copy(payload, b)

	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}

	var timer *time.Timer
	var timerC <-chan time.Time
	if dl := c.writeDeadline.Load(); dl != nil {
		d := time.Until(*dl)
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerC = timer.C
	}
	select {
	case c.writeSem <- struct{}{}:
	case <-c.closed:
		return 0, net.ErrClosed
	case <-timerC:
		return 0, os.ErrDeadlineExceeded
	}

	c.stateMu.Lock()
	select {
	case <-c.closed:
		c.stateMu.Unlock()
		<-c.writeSem
		return 0, net.ErrClosed
	default:
	}
	c.refCount.Add(1)
	c.stateMu.Unlock()

	var h uintptr
	if !c.isV6 {
		r1, _, callErr := procIcmpCreateFile.Call()
		if r1 == 0 || windows.Handle(r1) == windows.InvalidHandle {
			c.releaseRef()
			<-c.writeSem
			if callErr != nil {
				return 0, fmt.Errorf("IcmpCreateFile: %w", callErr)
			}
			return 0, errors.New("IcmpCreateFile failed")
		}
		h = r1
	} else {
		r1, _, callErr := procIcmp6CreateFile.Call()
		if r1 == 0 || windows.Handle(r1) == windows.InvalidHandle {
			c.releaseRef()
			<-c.writeSem
			if callErr != nil {
				return 0, fmt.Errorf("Icmp6CreateFile: %w", callErr)
			}
			return 0, errors.New("Icmp6CreateFile failed")
		}
		h = r1
	}
	ev, evErr := windows.CreateEvent(nil, 1, 0, nil)
	if evErr != nil {
		_, _, _ = procIcmpCloseHandle.Call(h)
		c.releaseRef()
		<-c.writeSem
		return 0, fmt.Errorf("CreateEvent: %w", evErr)
	}
	timeoutMs := c.writeTimeoutMs()
	go c.send(h, ev, payload, timeoutMs)
	return len(b), nil
}

func (c *windowsICMPConn) Read(b []byte) (int, error) {
	for {
		c.readWakeMu.Lock()
		wake := c.readWake
		c.readWakeMu.Unlock()
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		default:
		}
		dl := c.readDeadline.Load()
		var timer *time.Timer
		var timerC <-chan time.Time
		if dl != nil {
			d := time.Until(*dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		select {
		case data := <-c.replyCh:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, data), nil
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *windowsICMPConn) Close() error {
	c.closeOnce.Do(func() {
		c.stateMu.Lock()
		close(c.closed)
		_ = windows.SetEvent(c.closeEv)
		c.stateMu.Unlock()
		c.releaseRef()
	})
	return nil
}

func (c *windowsICMPConn) LocalAddr() net.Addr  { return &net.IPAddr{} }
func (c *windowsICMPConn) RemoteAddr() net.Addr { return c.remote }

func deadlinePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (c *windowsICMPConn) SetDeadline(t time.Time) error {
	dl := deadlinePtr(t)
	c.readDeadline.Store(dl)
	c.writeDeadline.Store(dl)
	c.wakeRead()
	return nil
}
func (c *windowsICMPConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Store(deadlinePtr(t))
	c.wakeRead()
	return nil
}
func (c *windowsICMPConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(deadlinePtr(t))
	return nil
}

func (c *windowsICMPConn) wakeRead() {
	c.readWakeMu.Lock()
	close(c.readWake)
	c.readWake = make(chan struct{})
	c.readWakeMu.Unlock()
}
