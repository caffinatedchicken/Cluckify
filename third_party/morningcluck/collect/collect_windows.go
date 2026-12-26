// Package collect takes read-only snapshots of processes and sockets on Windows.
// It only reads: no handle is opened with more than PROCESS_QUERY_LIMITED_INFORMATION.
package collect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"github.com/caffinatedchicken/TheMorningCluck/night"
)

var (
	iphlpapi                      = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable       = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable       = iphlpapi.NewProc("GetExtendedUdpTable")
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")
)

const (
	afInet                         = 2
	afInet6                        = 23
	tcpTableOwnerPidAll            = 5
	udpTableOwnerPid               = 1
	errInsufficientBuffer          = 122
	processQueryLimitedInformation = 0x1000

	tcpListen    = 2
	tcpTimeWait  = 11
	tcpClosed    = 1
	tcpDeleteTCB = 12
)

// Collector keeps a small cache so each process path is looked up once.
type Collector struct {
	cache map[uint32]night.Proc
}

// New returns a collector.
func New() *Collector { return &Collector{cache: map[uint32]night.Proc{}} }

// Take returns one snapshot.
func (c *Collector) Take() (night.Snapshot, error) {
	s := night.Snapshot{T: time.Now()}
	procs, err := c.processes()
	if err != nil {
		return s, fmt.Errorf("processes: %w", err)
	}
	s.Procs = procs
	for _, f := range []func() ([]night.Socket, error){c.tcp4, c.tcp6, c.udp4, c.udp6} {
		socks, err := f()
		if err != nil {
			return s, err
		}
		s.Sockets = append(s.Sockets, socks...)
	}
	return s, nil
}

func (c *Collector) processes() (map[uint32]night.Proc, error) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(h)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	out := map[uint32]night.Proc{}
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		name := syscall.UTF16ToString(e.ExeFile[:])
		if old, ok := c.cache[e.ProcessID]; ok && old.Name == name {
			out[e.ProcessID] = old
			continue
		}
		p := night.Proc{PID: e.ProcessID, Name: name, Exe: imagePath(e.ProcessID)}
		out[e.ProcessID] = p
	}
	c.cache = out // forget processes that are gone, so a reused PID is looked up again
	return out, nil
}

func imagePath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

// table calls GetExtendedTcpTable/GetExtendedUdpTable with a growing buffer.
func table(proc *syscall.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(64 * 1024)
	for tries := 0; tries < 8; tries++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
		switch r {
		case 0:
			return buf[:size], nil
		case errInsufficientBuffer:
			size += 16 * 1024 // the table can grow between the two calls
			continue
		default:
			return nil, fmt.Errorf("%s: %w", proc.Name, syscall.Errno(r))
		}
	}
	return nil, fmt.Errorf("%s: table kept growing", proc.Name)
}

func port(dw uint32) uint16 { // port is in network byte order in the low 16 bits
	return uint16(dw>>8&0xff) | uint16(dw&0xff)<<8
}

func ap4(dw []byte, p uint32) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(dw[:4])), port(p)).String()
}

func ap6(b []byte, scope uint32, p uint32) string {
	a := netip.AddrFrom16([16]byte(b[:16]))
	if scope != 0 && a.IsLinkLocalUnicast() {
		a = a.WithZone(fmt.Sprint(scope))
	}
	return netip.AddrPortFrom(a, port(p)).String()
}

func keepTCP(state, pid uint32) bool {
	switch state {
	case tcpTimeWait, tcpClosed, tcpDeleteTCB:
		return false
	}
	return pid != 0
}

func rows(buf []byte, rowSize int) (int, error) {
	if len(buf) < 4 {
		return 0, fmt.Errorf("short table")
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if 4+n*rowSize > len(buf) {
		return 0, fmt.Errorf("table says %d rows but holds fewer", n)
	}
	return n, nil
}

func (c *Collector) tcp4() ([]night.Socket, error) {
	buf, err := table(procGetExtendedTcpTable, afInet, tcpTableOwnerPidAll)
	if err != nil {
		return nil, err
	}
	const rs = 24 // MIB_TCPROW_OWNER_PID
	n, err := rows(buf, rs)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var out []night.Socket
	for i := 0; i < n; i++ {
		r := buf[4+i*rs:]
		state, pid := le.Uint32(r[0:]), le.Uint32(r[20:])
		if !keepTCP(state, pid) {
			continue
		}
		s := night.Socket{Proto: "tcp", Local: ap4(r[4:], le.Uint32(r[8:])), PID: pid, Listen: state == tcpListen}
		if !s.Listen {
			s.Remote = ap4(r[12:], le.Uint32(r[16:]))
		}
		out = append(out, s)
	}
	return out, nil
}

func (c *Collector) tcp6() ([]night.Socket, error) {
	buf, err := table(procGetExtendedTcpTable, afInet6, tcpTableOwnerPidAll)
	if err != nil {
		return nil, err
	}
	const rs = 56 // MIB_TCP6ROW_OWNER_PID
	n, err := rows(buf, rs)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var out []night.Socket
	for i := 0; i < n; i++ {
		r := buf[4+i*rs:]
		state, pid := le.Uint32(r[48:]), le.Uint32(r[52:])
		if !keepTCP(state, pid) {
			continue
		}
		s := night.Socket{Proto: "tcp6", Local: ap6(r[0:], le.Uint32(r[16:]), le.Uint32(r[20:])), PID: pid, Listen: state == tcpListen}
		if !s.Listen {
			s.Remote = ap6(r[24:], le.Uint32(r[40:]), le.Uint32(r[44:]))
		}
		out = append(out, s)
	}
	return out, nil
}

// UDP has no connections; every bound socket counts as listening.
func (c *Collector) udp4() ([]night.Socket, error) {
	buf, err := table(procGetExtendedUdpTable, afInet, udpTableOwnerPid)
	if err != nil {
		return nil, err
	}
	const rs = 12 // MIB_UDPROW_OWNER_PID
	n, err := rows(buf, rs)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var out []night.Socket
	for i := 0; i < n; i++ {
		r := buf[4+i*rs:]
		out = append(out, night.Socket{Proto: "udp", Local: ap4(r[0:], le.Uint32(r[4:])), PID: le.Uint32(r[8:]), Listen: true})
	}
	return out, nil
}

func (c *Collector) udp6() ([]night.Socket, error) {
	buf, err := table(procGetExtendedUdpTable, afInet6, udpTableOwnerPid)
	if err != nil {
		return nil, err
	}
	const rs = 28 // MIB_UDP6ROW_OWNER_PID
	n, err := rows(buf, rs)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var out []night.Socket
	for i := 0; i < n; i++ {
		r := buf[4+i*rs:]
		out = append(out, night.Socket{Proto: "udp6", Local: ap6(r[0:], le.Uint32(r[16:]), le.Uint32(r[20:])), PID: le.Uint32(r[24:]), Listen: true})
	}
	return out, nil
}

// Elevated reports whether this process runs with admin rights.
func Elevated() bool {
	var tok syscall.Token
	p, _ := syscall.GetCurrentProcess()
	if syscall.OpenProcessToken(p, syscall.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	var elev, n uint32
	const tokenElevation = 20
	if syscall.GetTokenInformation(tok, tokenElevation, (*byte)(unsafe.Pointer(&elev)), 4, &n) != nil {
		return false
	}
	return elev != 0
}
