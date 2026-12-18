//go:build windows

// Package svcclient is the GUI side of the CLUCKIFY service pipe. It uses only
// the standard library (raw syscalls), so the portable Cluckify.exe gains no
// dependencies. Before trusting an answer it checks that the pipe's server
// process is the running CLUCKIFY service (protection against another
// program squatting the pipe name), and it opens the pipe with
// SECURITY_IDENTIFICATION so the server cannot impersonate the user.
package svcclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
)

var (
	advapi32                     = syscall.NewLazyDLL("advapi32.dll")
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	pOpenSCManagerW              = advapi32.NewProc("OpenSCManagerW")
	pOpenServiceW                = advapi32.NewProc("OpenServiceW")
	pQueryServiceStatusEx        = advapi32.NewProc("QueryServiceStatusEx")
	pCloseServiceHandle          = advapi32.NewProc("CloseServiceHandle")
	pGetNamedPipeServerProcessId = kernel32.NewProc("GetNamedPipeServerProcessId")
)

const (
	scManagerConnect   = 0x0001
	serviceQueryStatus = 0x0004
	scStatusProcInfo   = 0
	serviceRunning     = 4
	serviceStopped     = 1

	securitySQOSPresent    = 0x00100000
	securityIdentification = 1 << 16
)

// State of the service as seen by the GUI.
type State int

const (
	NotInstalled State = iota
	Stopped
	Running
	Other
)

// Errors.
var (
	ErrNotInstalled = errors.New("CLUCKIFY service is not installed")
	ErrNotRunning   = errors.New("CLUCKIFY service is installed but not running")
	ErrImposter     = errors.New("the pipe is served by a process that is not the CLUCKIFY service – answer ignored")
)

type serviceStatusProcess struct {
	ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessID, ServiceFlags uint32
}

// ServiceState queries the service control manager (no admin rights needed).
func ServiceState() (State, uint32) {
	scm, _, _ := pOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return Other, 0
	}
	defer pCloseServiceHandle.Call(scm)
	name, _ := syscall.UTF16PtrFromString(svcproto.ServiceName)
	h, _, _ := pOpenServiceW.Call(scm, uintptr(unsafe.Pointer(name)), serviceQueryStatus)
	if h == 0 {
		return NotInstalled, 0
	}
	defer pCloseServiceHandle.Call(h)
	var ss serviceStatusProcess
	var need uint32
	r, _, _ := pQueryServiceStatusEx.Call(h, scStatusProcInfo, uintptr(unsafe.Pointer(&ss)), unsafe.Sizeof(ss), uintptr(unsafe.Pointer(&need)))
	if r == 0 {
		return Other, 0
	}
	switch ss.CurrentState {
	case serviceRunning:
		return Running, ss.ProcessID
	case serviceStopped:
		return Stopped, 0
	}
	return Other, ss.ProcessID
}

// Query sends one request and returns the verified response.
func Query(op string) (*svcproto.Response, error) { return QueryPath(op, "") }

// QueryPath sends a request that carries a program path (stage C app ops).
func QueryPath(op, path string) (*svcproto.Response, error) { return QueryBind(op, path, "") }

// QueryBind sends a request with a program path and an endpoint (stage E).
func QueryBind(op, path, endpoint string) (*svcproto.Response, error) {
	st, pid := ServiceState()
	switch st {
	case NotInstalled:
		return nil, ErrNotInstalled
	case Stopped, Other:
		if pid == 0 {
			return nil, ErrNotRunning
		}
	}
	name, _ := syscall.UTF16PtrFromString(svcproto.PipeName)
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_EXISTING, securitySQOSPresent|securityIdentification, 0)
	if err != nil {
		return nil, fmt.Errorf("open service pipe: %w", err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() { // hard deadline for the whole exchange
		select {
		case <-done:
		case <-time.After(svcproto.IOTimeout + 10*time.Second): // first status can take a few seconds
			syscall.CloseHandle(h)
		}
	}()
	defer syscall.CloseHandle(h)

	var spid uint32
	if r, _, _ := pGetNamedPipeServerProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&spid))); r == 0 || spid != pid {
		return nil, ErrImposter
	}
	var n uint32
	req := svcproto.EncodeRequestBind(op, path, endpoint)
	if err := syscall.WriteFile(h, req, &n, nil); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	data, err := readLine(h, svcproto.MaxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	var resp svcproto.Response
	if jerr := json.Unmarshal(data, &resp); jerr != nil {
		return nil, fmt.Errorf("bad response: %v", jerr)
	}
	if resp.V != svcproto.Version {
		return nil, fmt.Errorf("service speaks protocol %d, GUI expects %d – update both", resp.V, svcproto.Version)
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// readLine reads until '\n' (excluded) or until max bytes.
func readLine(h syscall.Handle, max int) ([]byte, error) {
	var data []byte
	buf := make([]byte, 32<<10)
	for len(data) <= max {
		var n uint32
		err := syscall.ReadFile(h, buf, &n, nil)
		data = append(data, buf[:n]...)
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return data[:i], nil
		}
		if err != nil && err != syscall.ERROR_MORE_DATA {
			return nil, err
		}
		if n == 0 && err == nil {
			return nil, errors.New("pipe closed")
		}
	}
	return nil, errors.New("response too large")
}
