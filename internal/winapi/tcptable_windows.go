//go:build windows

// Package winapi wraps the few Windows APIs CLUCKIFY needs, using only the Go
// standard library (no cgo, no third-party bindings). Nothing here requires
// administrator rights.
package winapi

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")

	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPidAll = 5
	udpTableOwnerPid    = 1

	processQueryLimitedInformation = 0x1000
	errInsufficientBuffer          = 122
)

// TCPState names (MIB_TCP_STATE).
var tcpStates = map[uint32]string{
	1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
	6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK",
	11: "TIME_WAIT", 12: "DELETE_TCB",
}

// Endpoint is one row of the system TCP/UDP tables.
type Endpoint struct {
	Proto      string // "TCP", "TCP6", "UDP", "UDP6"
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	State      string
	PID        int
}

func ntohs(p uint32) int { return int((p&0xff)<<8 | (p>>8)&0xff) }

func callTable(proc *syscall.LazyProc, family, class uintptr) ([]byte, error) {
	size := uint32(16 * 1024)
	for i := 0; i < 5; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if r == 0 {
			return buf[:size], nil
		}
		if r != errInsufficientBuffer {
			return nil, syscall.Errno(r)
		}
		size += 4096
	}
	return nil, syscall.Errno(errInsufficientBuffer)
}

// Connections returns all TCP (v4+v6) connections and UDP endpoints with owning PIDs.
func Connections(includeUDP bool) ([]Endpoint, error) {
	var out []Endpoint
	le := binary.LittleEndian

	if b, err := callTable(procGetExtendedTcpTable, afInet, tcpTableOwnerPidAll); err == nil && len(b) >= 4 {
		n := int(le.Uint32(b))
		const sz = 24
		for i := 0; i < n && 4+(i+1)*sz <= len(b); i++ {
			r := b[4+i*sz:]
			out = append(out, Endpoint{
				Proto:      "TCP",
				State:      tcpStates[le.Uint32(r[0:])],
				LocalIP:    net.IP(append([]byte(nil), r[4:8]...)),
				LocalPort:  ntohs(le.Uint32(r[8:])),
				RemoteIP:   net.IP(append([]byte(nil), r[12:16]...)),
				RemotePort: ntohs(le.Uint32(r[16:])),
				PID:        int(le.Uint32(r[20:])),
			})
		}
	} else if err != nil {
		return nil, err
	}

	if b, err := callTable(procGetExtendedTcpTable, afInet6, tcpTableOwnerPidAll); err == nil && len(b) >= 4 {
		n := int(le.Uint32(b))
		const sz = 56
		for i := 0; i < n && 4+(i+1)*sz <= len(b); i++ {
			r := b[4+i*sz:]
			out = append(out, Endpoint{
				Proto:      "TCP6",
				LocalIP:    net.IP(append([]byte(nil), r[0:16]...)),
				LocalPort:  ntohs(le.Uint32(r[20:])),
				RemoteIP:   net.IP(append([]byte(nil), r[24:40]...)),
				RemotePort: ntohs(le.Uint32(r[44:])),
				State:      tcpStates[le.Uint32(r[48:])],
				PID:        int(le.Uint32(r[52:])),
			})
		}
	}

	if includeUDP {
		if b, err := callTable(procGetExtendedUdpTable, afInet, udpTableOwnerPid); err == nil && len(b) >= 4 {
			n := int(le.Uint32(b))
			const sz = 12
			for i := 0; i < n && 4+(i+1)*sz <= len(b); i++ {
				r := b[4+i*sz:]
				out = append(out, Endpoint{Proto: "UDP", LocalIP: net.IP(append([]byte(nil), r[0:4]...)),
					LocalPort: ntohs(le.Uint32(r[4:])), PID: int(le.Uint32(r[8:]))})
			}
		}
		if b, err := callTable(procGetExtendedUdpTable, afInet6, udpTableOwnerPid); err == nil && len(b) >= 4 {
			n := int(le.Uint32(b))
			const sz = 28
			for i := 0; i < n && 4+(i+1)*sz <= len(b); i++ {
				r := b[4+i*sz:]
				out = append(out, Endpoint{Proto: "UDP6", LocalIP: net.IP(append([]byte(nil), r[0:16]...)),
					LocalPort: ntohs(le.Uint32(r[20:])), PID: int(le.Uint32(r[24:]))})
			}
		}
	}
	return out, nil
}

type nameEntry struct {
	name string
	path string
	at   time.Time
}

var (
	nameMu    sync.Mutex
	nameCache = map[int]nameEntry{}
)

// ProcessName returns the executable name (and full path when available) of pid.
func ProcessName(pid int) (name, path string) {
	switch pid {
	case 0:
		return "System Idle", ""
	case 4:
		return "System", ""
	}
	nameMu.Lock()
	if e, ok := nameCache[pid]; ok && time.Since(e.at) < 30*time.Second {
		nameMu.Unlock()
		return e.name, e.path
	}
	nameMu.Unlock()

	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h != 0 {
		buf := make([]uint16, 1024)
		n := uint32(len(buf))
		r, _, _ := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
		procCloseHandle.Call(h)
		if r != 0 {
			path = syscall.UTF16ToString(buf[:n])
			name = filepath.Base(path)
		}
	}
	if name == "" {
		name = "pid " + itoa(pid)
	}
	nameMu.Lock()
	if len(nameCache) > 4096 {
		nameCache = map[int]nameEntry{}
	}
	nameCache[pid] = nameEntry{name, path, time.Now()}
	nameMu.Unlock()
	return name, path
}

// LookupClient finds the process that owns the client side of a loopback
// connection to the proxy. Used by CLUCKPROXY for per-application rules.
func LookupClient(client, server net.Addr) (int, string) {
	ca, ok1 := client.(*net.TCPAddr)
	sa, ok2 := server.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return 0, ""
	}
	find := func(eps []Endpoint) (int, string, bool) {
		for _, e := range eps {
			if e.LocalPort == ca.Port && e.RemotePort == sa.Port && e.LocalIP.Equal(ca.IP) {
				n, _ := ProcessName(e.PID)
				return e.PID, n, true
			}
		}
		return 0, "", false
	}
	// Reuse a very recent table first; the TCP table is cheap but not free.
	tblMu.Lock()
	cached, at := tblCache, tblAt
	tblMu.Unlock()
	if time.Since(at) < 300*time.Millisecond {
		if pid, n, ok := find(cached); ok {
			return pid, n
		}
	}
	eps, err := Connections(false)
	if err != nil {
		return 0, ""
	}
	tblMu.Lock()
	tblCache, tblAt = eps, time.Now()
	tblMu.Unlock()
	pid, n, _ := find(eps)
	return pid, n
}

var (
	tblMu    sync.Mutex
	tblCache []Endpoint
	tblAt    time.Time
)

func itoa(i int) string {
	var b [20]byte
	p := len(b)
	if i == 0 {
		return "0"
	}
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b[p:])
}

// RunningImages returns the lower-case image names (e.g. "proxifier.exe")
// of all running processes. Standard library only.
func RunningImages() map[string]bool {
	out := map[string]bool{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		out[strings.ToLower(syscall.UTF16ToString(e.ExeFile[:]))] = true
	}
	return out
}
