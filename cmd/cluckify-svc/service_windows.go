//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type service struct {
	log *logger
	can *canaryMgr

	mu     sync.Mutex
	cached *svcproto.Status
	at     time.Time
}

func runService() {
	l := newLogger()
	defer l.close()
	l.printf("start %s stage %s", version.Version, svcproto.Stage)
	setCrashOutput(l)
	if err := svc.Run(svcproto.ServiceName, &service{log: l, can: newCanaryMgr(l)}); err != nil {
		l.printf("service stopped with error: %v", err)
	}
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	p, err := newPipeServer(s)
	if err != nil {
		s.log.printf("pipe: %v", err)
		return true, 1
	}
	// Crash/restart/reboot check of the canary before accepting requests.
	s.can.start()
	s.can.autoReapply() // Safe locks that ended with a clean stop come back
	go p.serve()
	// Periodic integrity check of Strict Lockdown (stage D).
	done := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.printf("PANIC in the integrity check: %v", r)
			}
		}()
		t := time.NewTicker(verifyEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				s.can.verify()
				s.invalidate()
			}
		}
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			close(done)
			p.stop()
			s.can.stop()
			s.log.printf("stop")
			return false, 0
		}
	}
	return false, 0
}

// verifyEvery is how often Strict Lockdown filters are checked (and
// repaired if someone removed or disabled them).
const verifyEvery = 30 * time.Second

// status returns a cached status (WFP enumeration can take a moment).
func (s *service) status() *svcproto.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached == nil || time.Since(s.at) > 10*time.Second {
		st, raw := wfpread.StatusRaw(version.Version)
		st.Canary = s.can.status(raw)
		s.cached, s.at = st, time.Now()
	}
	return s.cached
}

func (s *service) invalidate() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

// write runs a write operation (stage B canary, stage C program blocks).
func (s *service) write(op, path, endpoint string) error {
	defer s.invalidate()
	switch op {
	case svcproto.OpCanarySafe:
		return s.can.apply(canary.ModeSafe)
	case svcproto.OpCanaryStrict:
		return s.can.apply(canary.ModeStrict)
	case svcproto.OpCanaryRemove:
		return s.can.remove()
	case svcproto.OpAppBlock:
		return s.can.appBlock(path, canary.ModeSafe)
	case svcproto.OpAppBlockStrict:
		return s.can.appBlock(path, canary.ModeStrict)
	case svcproto.OpAck:
		return s.can.ack()
	case svcproto.OpAppBind:
		return s.can.appBind(path, endpoint, canary.ModeSafe)
	case svcproto.OpAppBindStrict:
		return s.can.appBind(path, endpoint, canary.ModeStrict)
	case svcproto.OpAppReapply:
		return s.can.reapply()
	case svcproto.OpAppUnblock:
		return s.can.appUnblock(path)
	}
	return svcproto.ErrBadRequest
}

// --- named pipe ----------------------------------------------------------

type pipeServer struct {
	s       *service
	sa      *windows.SecurityAttributes
	first   windows.Handle
	stopped chan struct{}
	once    sync.Once
}

func newPipeServer(s *service) (*pipeServer, error) {
	sd, err := windows.SecurityDescriptorFromString(svcproto.PipeSDDL)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p := &pipeServer{s: s, sa: sa, stopped: make(chan struct{})}
	// FILE_FLAG_FIRST_PIPE_INSTANCE: fails if another process already owns
	// the pipe name (pipe squatting) instead of silently joining it.
	h, err := p.create(true)
	if err != nil {
		return nil, fmt.Errorf("create pipe (is another process using %s?): %w", svcproto.PipeName, err)
	}
	p.first = h
	return p, nil
}

func (p *pipeServer) create(first bool) (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(svcproto.PipeName)
	flags := uint32(windows.PIPE_ACCESS_DUPLEX)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(name, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		4, svcproto.MaxResponseBytes, svcproto.MaxRequestBytes, 0, p.sa)
}

func (p *pipeServer) serve() {
	h := p.first
	fails := 0
	for {
		err := windows.ConnectNamedPipe(h, nil)
		select {
		case <-p.stopped:
			windows.CloseHandle(h)
			return
		default:
		}
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			// Never spin: back off on repeated errors (up to 30 s) and log
			// only the first few, so a broken pipe can never eat CPU or disk.
			windows.CloseHandle(h)
			fails++
			if fails <= 5 {
				p.s.log.printf("connect: %v", err)
			}
			d := time.Duration(fails) * 200 * time.Millisecond
			if d > 30*time.Second {
				d = 30 * time.Second
			}
			select {
			case <-p.stopped:
				return
			case <-time.After(d):
			}
		} else {
			fails = 0
			go p.handle(h)
		}
		var cerr error
		h, cerr = p.create(false)
		if cerr != nil {
			p.s.log.printf("create pipe instance: %v – pipe server stopped (service stays idle)", cerr)
			return
		}
	}
}

func (p *pipeServer) stop() {
	p.once.Do(func() {
		close(p.stopped)
		// Wake the blocking ConnectNamedPipe by connecting once ourselves.
		name, _ := windows.UTF16PtrFromString(svcproto.PipeName)
		if h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
			windows.CloseHandle(h)
		}
	})
}

// handle serves exactly one request on a connected instance.
func (p *pipeServer) handle(h windows.Handle) {
	defer windows.CloseHandle(h)
	defer windows.DisconnectNamedPipe(h)
	// A panic while handling one request must not take the service down
	// silently: log it with the stack and answer with an error. WFP
	// transactions and locks are released by their deferred calls during
	// unwinding, so the state stays consistent.
	defer func() {
		if r := recover(); r != nil {
			p.s.log.printf("PANIC while handling a request: %v\n%s", r, debug.Stack())
			p.s.invalidate()
			b, _ := json.Marshal(svcproto.Response{V: svcproto.Version, Stage: svcproto.Stage,
				Error: fmt.Sprintf("internal error in the CLUCKIFY service (logged in service.log): %v", r)})
			var n uint32
			windows.WriteFile(h, append(b, '\n'), &n, nil)
			windows.FlushFileBuffers(h)
		}
	}()
	// Deadline for receiving the request: a client that does not send a
	// complete line in time is disconnected (this unblocks ReadFile). It does
	// not cover building the status, which may take a few seconds.
	readDone := make(chan struct{})
	go func() {
		select {
		case <-readDone:
		case <-time.After(svcproto.IOTimeout):
			windows.DisconnectNamedPipe(h)
		}
	}()

	var pid uint32
	windows.GetNamedPipeClientProcessId(h, &pid)
	client := processImage(pid)

	line, err := readLine(h, svcproto.MaxRequestBytes)
	close(readDone)
	var resp svcproto.Response
	resp.V, resp.Stage = svcproto.Version, svcproto.Stage
	if err == nil {
		var r svcproto.Request
		r, err = svcproto.ParseRequest(line)
		if err == nil && svcproto.IsWriteOp(r.Op) {
			// Write operations: only from an elevated (administrator) client.
			if eerr := clientElevated(h); eerr != nil {
				err = fmt.Errorf("%w: %s requires an elevated (administrator) client: %v", svcproto.ErrBadRequest, r.Op, eerr)
			} else {
				p.s.log.printf("write %s %s %s from pid %d (%s)", r.Op, r.Path, r.Endpoint, pid, client)
				if werr := p.s.write(r.Op, r.Path, r.Endpoint); werr != nil {
					// The operation itself failed (not a bad request): report it.
					resp.Error = werr.Error()
					p.s.log.printf("write %s failed: %v", r.Op, werr)
				} else {
					resp.OK = true
				}
				resp.Status = p.s.status()
				goto send
			}
		}
		if err == nil {
			resp.OK = true
			if r.Op == svcproto.OpStatus {
				resp.Status = p.s.status()
			}
			p.s.log.printf("request %s from pid %d (%s)", r.Op, pid, client)
		}
	}
	if err != nil {
		resp.OK, resp.Error = false, err.Error()
		p.s.log.printf("rejected request from pid %d (%s): %v", pid, client, err)
	}
send:
	b, _ := json.Marshal(resp)
	b = append(b, '\n')
	var n uint32
	windows.WriteFile(h, b, &n, nil)
	windows.FlushFileBuffers(h)
}

func readLine(h windows.Handle, max int) ([]byte, error) {
	var buf []byte
	tmp := make([]byte, 512)
	for len(buf) <= max {
		var n uint32
		err := windows.ReadFile(h, tmp, &n, nil)
		buf = append(buf, tmp[:n]...)
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			return buf[:i], nil
		}
		if err != nil && err != windows.ERROR_MORE_DATA {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: request too large", svcproto.ErrBadRequest)
}

func processImage(pid uint32) string {
	if pid == 0 {
		return "?"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "?"
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return "?"
	}
	return windows.UTF16ToString(buf[:n])
}

// --- log -------------------------------------------------------------------

type logger struct {
	mu sync.Mutex
	f  *os.File
}

func newLogger() *logger {
	l := &logger{}
	if dir, err := dataDir(); err == nil {
		os.MkdirAll(dir, 0o755)
		p := filepath.Join(dir, "service.log")
		if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
			os.Rename(p, p+".1")
		}
		l.f, _ = os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	return l
}

func (l *logger) printf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		if st, err := l.f.Stat(); err == nil && st.Size() > 4<<20 {
			return // hard cap: the log can never fill the disk
		}
		fmt.Fprintf(l.f, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(f, a...))
	}
}

func (l *logger) close() {
	if l.f != nil {
		l.f.Close()
	}
}

// --- client elevation ------------------------------------------------------

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// clientElevated checks the pipe client's token. The client opens the pipe
// with SECURITY_IDENTIFICATION, which allows querying its token but not
// acting as it.
func clientElevated(h windows.Handle) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
		return fmt.Errorf("impersonate: %v", e)
	}
	var tok windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if rerr := windows.RevertToSelf(); rerr != nil {
		// Must never keep running as the client: stop the process.
		panic("RevertToSelf failed: " + rerr.Error())
	}
	if err != nil {
		return fmt.Errorf("open client token: %v", err)
	}
	defer tok.Close()
	if !tok.IsElevated() {
		return errors.New("client is not elevated")
	}
	return nil
}

// setCrashOutput sends Go's crash report (fatal errors such as access
// violations, and unrecovered panics in any goroutine, with all stacks) to
// %ProgramData%\CLUCKIFY\crash.log. A Windows service has no console, so
// without this a crash leaves no trace but exit code 1067.
func setCrashOutput(l *logger) {
	dir, err := dataDir()
	if err != nil {
		return
	}
	p := filepath.Join(dir, "crash.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		l.printf("crash log: %v", err)
		return
	}
	fmt.Fprintf(f, "\n=== %s service %s started (pid %d) ===\n", time.Now().Format(time.RFC3339), version.Version, os.Getpid())
	debug.SetTraceback("all")
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		l.printf("crash log: %v", err)
	}
	f.Close() // SetCrashOutput keeps its own duplicate of the handle
}
