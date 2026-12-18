package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

func startProxy(t *testing.T, def rules.Action, rs []rules.Rule) (*Server, string) {
	t.Helper()
	s := New(monitor.New(100), rules.NewEngine(def, rs))
	s.Lookup = func(client, server net.Addr) (int, string) { return 42, "test.exe" }
	if err := s.Start([]string{"127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, s.Addrs()[0]
}

func origin(t *testing.T) (*httptest.Server, string, int) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	p, _ := strconv.Atoi(u.Port())
	return ts, u.Hostname(), p
}

func httpClientVia(proxyAddr string) *http.Client {
	pu, _ := url.Parse("http://" + proxyAddr)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
}

func TestHTTPProxy(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	ts, _, _ := origin(t)
	resp, err := httpClientVia(addr).Get(ts.URL + "/abc")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello /abc" {
		t.Fatalf("got %q", b)
	}
	waitFor(t, func() bool { return s.Mon.Stats().Allowed == 1 && s.Mon.Stats().Active == 0 })
	l := s.Mon.List()
	if l[0].App != "test.exe" || l[0].Protocol != "HTTP" || l[0].Down == 0 {
		t.Fatalf("bad record %+v", l[0])
	}
}

func TestHTTPSConnectTunnel(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secure") }))
	defer ts.Close()
	_, addr := startProxy(t, rules.Allow, nil)
	pu, _ := url.Parse("http://" + addr)
	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(pu)
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := c.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "secure" {
		t.Fatalf("got %q", b)
	}
}

// socksGet performs a raw SOCKS5 CONNECT and an HTTP GET through it.
func socksGet(proxyAddr, host string, port int, path string) (string, byte, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		return "", 0, err
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return "", 0, err
	}
	if rep[1] != 0 {
		return "", rep[1], nil
	}
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", 0, err
	}
	b, _ := io.ReadAll(resp.Body)
	return string(b), 0, nil
}

func TestSOCKS5WithDomain(t *testing.T) {
	_, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	body, rep, err := socksGet(addr, "localhost", port, "/s")
	if err != nil || rep != 0 || body != "hello /s" {
		t.Fatalf("body=%q rep=%d err=%v", body, rep, err)
	}
}

func TestRulesBlock(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, []rules.Rule{{ID: "r1", Enabled: true, Action: rules.Block, Host: "localhost"}})
	_, _, port := origin(t)
	_, rep, err := socksGet(addr, "localhost", port, "/")
	if err != nil || rep != repNotAllowed {
		t.Fatalf("expected not-allowed, rep=%d err=%v", rep, err)
	}
	// HTTP CONNECT is blocked with 403.
	c, _ := net.Dial("tcp", addr)
	fmt.Fprintf(c, "CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n", port, port)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	c.Close()
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403, got %v %v", resp, err)
	}
	waitFor(t, func() bool { return s.Mon.Stats().Blocked == 2 })
	ev := s.Mon.DrainEvents()
	found := false
	for _, e := range ev {
		if e.Kind == monitor.EventBlocked {
			found = true
		}
	}
	if !found {
		t.Fatal("no blocked event")
	}
}

func TestDefaultDeny(t *testing.T) {
	_, addr := startProxy(t, rules.Block, []rules.Rule{{ID: "ok", Enabled: true, Action: rules.Allow, Host: "127.0.0.1"}})
	ts, _, port := origin(t)
	if _, err := httpClientVia(addr).Get(ts.URL); err != nil { // 127.0.0.1 allowed
		t.Fatal(err)
	}
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != repNotAllowed {
		t.Fatalf("localhost should be denied by default, rep=%d", rep)
	}
}

func TestUpstreamChainingSOCKSAndHTTP(t *testing.T) {
	_, _, port := origin(t)
	for _, typ := range []string{"socks5", "http"} {
		t.Run(typ, func(t *testing.T) {
			up, upAddr := startProxy(t, rules.Allow, nil)
			front, frontAddr := startProxy(t, rules.Allow, nil)
			front.SetSettings(Settings{Upstream: config.Upstream{Type: typ, Address: upAddr}})
			body, rep, err := socksGet(frontAddr, "localhost", port, "/chain")
			if err != nil || rep != 0 || body != "hello /chain" {
				t.Fatalf("body=%q rep=%d err=%v", body, rep, err)
			}
			waitFor(t, func() bool { return up.Mon.Stats().Total >= 1 })
			// The upstream must have received the hostname, not a resolved IP (remote DNS).
			if h := up.Mon.List()[0].Host; h != "localhost" {
				t.Fatalf("upstream saw host %q, want localhost", h)
			}
			if r := front.Mon.List()[0].Route; !strings.HasPrefix(r, "upstream "+typ) {
				t.Fatalf("route %q", r)
			}
		})
	}
}

func TestUpstreamFailClosed(t *testing.T) {
	_, _, port := origin(t)
	front, addr := startProxy(t, rules.Allow, nil)
	front.SetSettings(Settings{Upstream: config.Upstream{Type: "socks5", Address: "127.0.0.1:1"}})
	_, rep, err := socksGet(addr, "localhost", port, "/")
	if err != nil || rep == 0 {
		t.Fatalf("must fail closed when upstream is down (rep=%d err=%v)", rep, err)
	}
}

func TestKillSwitch(t *testing.T) {
	_, _, port := origin(t)
	s, addr := startProxy(t, rules.Allow, nil)
	var up atomic.Bool
	up.Store(true)
	s.Adapter = func(string) (bool, bool) { return true, up.Load() }
	s.SetSettings(Settings{KillSwitch: config.KillSwitch{Enabled: true, Adapter: "wg0"}})
	if _, rep, err := socksGet(addr, "localhost", port, "/"); err != nil || rep != 0 {
		t.Fatalf("should work while VPN up: rep=%d err=%v", rep, err)
	}

	// Hold a tunnel open, then drop the "VPN": the tunnel must be closed.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, c)
		}
	}()
	lp := ln.Addr().(*net.TCPAddr).Port
	c, _ := net.Dial("tcp", addr)
	fmt.Fprintf(c, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n", lp)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("tunnel: %v %v", resp, err)
	}
	up.Store(false)
	s.checkKillSwitch()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("tunnel should have been closed by kill switch")
	}
	c.Close()
	if en, tripped := s.KillSwitchState(); !en || !tripped {
		t.Fatal("kill switch should be tripped")
	}
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != repNotAllowed {
		t.Fatalf("new connections must be refused, rep=%d", rep)
	}
	up.Store(true)
	s.checkKillSwitch()
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != 0 {
		t.Fatalf("should recover, rep=%d", rep)
	}
}

func TestBindMissingAdapterFailsClosed(t *testing.T) {
	_, _, port := origin(t)
	s, addr := startProxy(t, rules.Allow, nil)
	s.SetSettings(Settings{BindAdapter: "does-not-exist-123"})
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != repNetworkUnreachable {
		t.Fatalf("expected network unreachable, rep=%d", rep)
	}
}

func TestDirectRequestToProxyIsRejected(t *testing.T) {
	_, addr := startProxy(t, rules.Allow, nil)
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 400 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestStopClosesEverything(t *testing.T) {
	s := New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	if err := s.Start([]string{"127.0.0.1:0", "[::1]:0"}); err != nil {
		// No IPv6 loopback on this machine: still verify the IPv4 path, and
		// that the failed multi-listen left nothing behind.
		if err := s.Start([]string{"127.0.0.1:0", "127.0.0.1:0"}); err != nil {
			t.Fatal(err)
		}
	}
	a := s.Addrs()
	s.Stop()
	for _, x := range a {
		if c, err := net.DialTimeout("tcp", x, time.Second); err == nil {
			c.Close()
			t.Fatalf("%s still listening", x)
		}
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

type stubResolver struct {
	m   map[string]net.IP
	err error
	n   int
}

func (s *stubResolver) Name() string { return "stub DNS" }
func (s *stubResolver) Resolve(_ context.Context, host string) ([]net.IP, error) {
	s.n++
	if s.err != nil {
		return nil, s.err
	}
	if ip, ok := s.m[host]; ok {
		return []net.IP{ip}, nil
	}
	return nil, errors.New("no such host")
}

func TestUsesProfileResolver(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	res := &stubResolver{m: map[string]net.IP{"intranet.test": net.IPv4(127, 0, 0, 1)}}
	s.SetSettings(Settings{Resolver: res})
	body, rep, err := socksGet(addr, "intranet.test", port, "/dns")
	if err != nil || rep != 0 || body != "hello /dns" {
		t.Fatalf("body=%q rep=%d err=%v", body, rep, err)
	}
	if res.n != 1 {
		t.Fatalf("resolver used %d times", res.n)
	}
	waitFor(t, func() bool { return s.Mon.Stats().Active == 0 })
	if r := s.Mon.List()[0].Route; !strings.Contains(r, "stub DNS") {
		t.Fatalf("route %q", r)
	}
}

func TestResolverFailureNeverFallsBackToSystem(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	s.SetSettings(Settings{Resolver: &stubResolver{err: errors.New("DoH server unreachable")}})
	// "localhost" is resolvable by the OS; the proxy must still refuse.
	_, rep, err := socksGet(addr, "localhost", port, "/")
	if err != nil || rep != repHostUnreachable {
		t.Fatalf("expected host unreachable, rep=%d err=%v", rep, err)
	}
	waitFor(t, func() bool { return s.Mon.Stats().Failed == 1 })
	if r := s.Mon.List()[0].Reason; !strings.Contains(r, "DNS resolution failed") {
		t.Fatalf("reason %q", r)
	}
}

func TestUpstreamIgnoresLocalResolver(t *testing.T) {
	_, _, port := origin(t)
	_, upAddr := startProxy(t, rules.Allow, nil)
	front, frontAddr := startProxy(t, rules.Allow, nil)
	res := &stubResolver{err: errors.New("must not be called")}
	front.SetSettings(Settings{Upstream: config.Upstream{Type: "socks5", Address: upAddr}, Resolver: res})
	if body, rep, err := socksGet(frontAddr, "localhost", port, "/r"); err != nil || rep != 0 || body != "hello /r" {
		t.Fatalf("body=%q rep=%d err=%v", body, rep, err)
	}
	if res.n != 0 {
		t.Fatal("local resolver was used although an upstream does remote DNS")
	}
}

func TestProxyLoopIsRefused(t *testing.T) {
	s, addr := startProxy(t, rules.Allow, nil)
	_, _, port := origin(t)
	s.SelfPID = 4242
	s.Lookup = func(client, server net.Addr) (int, string) { return 4242, "Cluckify.exe" }
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != repNotAllowed {
		t.Fatalf("loop not refused, rep=%d", rep)
	}
	waitFor(t, func() bool { return s.Mon.Stats().Blocked == 1 })
	found := false
	for _, e := range s.Mon.DrainEvents() {
		if strings.Contains(e.Message, "proxy loop") {
			found = true
		}
	}
	if !found {
		t.Fatal("no loop event")
	}
	// Only the exact registered audit client socket is exempt; any other
	// own-process connection (e.g. one redirected back by Proxifier) is a loop.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	seen, undo := RegisterAuditClient(c.LocalAddr().String())
	defer undo()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	req := append([]byte{5, 1, 0, 3, 9}, "localhost"...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write(req)
	rep := make([]byte, 10)
	io.ReadFull(c, rep)
	c.Close()
	if rep[1] != 0 {
		t.Fatalf("registered audit client refused, rep=%d", rep[1])
	}
	if !seen() {
		t.Fatal("audit client not marked as seen")
	}
	if _, rep, _ := socksGet(addr, "localhost", port, "/"); rep != repNotAllowed {
		t.Fatalf("unregistered own-process connection allowed, rep=%d", rep)
	}
}

func TestConnectToOwnEndpointIsLoop(t *testing.T) {
	a, addrA := startProxy(t, rules.Allow, nil)
	_, addrB := startProxy(t, rules.Allow, nil)
	_, pb, _ := net.SplitHostPort(addrB)
	port, _ := strconv.Atoi(pb)
	// A client (any PID) asks endpoint A to connect to endpoint B: a loop.
	for _, host := range []string{"127.0.0.1", "localhost"} {
		if _, rep, _ := socksGet(addrA, host, port, "/"); rep != repNotAllowed {
			t.Fatalf("%s: connect to own endpoint allowed, rep=%d", host, rep)
		}
	}
	waitFor(t, func() bool { return a.Mon.Stats().Blocked == 2 })
	if r := a.Mon.List()[0].Reason; r != ReasonLoop {
		t.Fatalf("reason %q", r)
	}
}

func TestServeConnOverPipe(t *testing.T) {
	s := New(monitor.New(10), rules.NewEngine(rules.Block, nil)) // deny all
	cl, sv := net.Pipe()
	go s.ServeConn(sv)
	defer cl.Close()
	cl.SetDeadline(time.Now().Add(3 * time.Second))
	cl.Write([]byte{5, 1, 0})
	io.ReadFull(cl, make([]byte, 2))
	req := append([]byte{5, 1, 0, 3, 6}, "a.test"...)
	req = binary.BigEndian.AppendUint16(req, 443)
	cl.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(cl, rep); err != nil || rep[1] != repNotAllowed {
		t.Fatalf("rep=%v err=%v", rep, err)
	}
}

func TestProgramBlockedByServiceIsRefusedFirst(t *testing.T) {
	s := New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	s.Lookup = func(net.Addr, net.Addr) (int, string) { return 4242, "curl.exe" }
	s.ProgramBlocked = func(pid int) (string, bool) { return `C:\Windows\System32\curl.exe`, pid == 4242 }
	mc := &monitor.Conn{PID: 4242, App: "curl.exe", Host: "example.com", Port: 443}
	blocked, why := s.authorize(mc)
	if !blocked || !strings.HasPrefix(why, ReasonProgramBlocked) || !strings.Contains(why, "curl.exe") {
		t.Fatal(blocked, why)
	}
	// Another program is unaffected.
	if b, _ := s.authorize(&monitor.Conn{PID: 7, App: "firefox.exe", Host: "example.com", Port: 443}); b {
		t.Fatal("other program refused")
	}
}

func TestBoundProgramOnlyOnItsOwnEndpoint(t *testing.T) {
	s := New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	ff := `C:\Program Files\Mozilla Firefox\firefox.exe`
	s.ProgramBinding = func(pid int) (string, string) {
		if pid == 77 {
			return ff, "127.0.0.1:3686"
		}
		return `C:\x\other.exe`, ""
	}
	// On its own endpoint: allowed (the profile's rules apply as usual).
	if b, why := s.authorize(&monitor.Conn{PID: 77, Local: "127.0.0.1:3686", Host: "example.com", Port: 443}); b {
		t.Fatalf("own endpoint refused: %s", why)
	}
	// On another endpoint: refused, whatever the port.
	b, why := s.authorize(&monitor.Conn{PID: 77, Local: "127.0.0.1:3687", Host: "example.com", Port: 443})
	if !b || !strings.HasPrefix(why, ReasonBoundElsewhere) || !strings.Contains(why, "127.0.0.1:3686") {
		t.Fatal(b, why)
	}
	// Unknown listener address: never treated as its endpoint.
	if b, _ := s.authorize(&monitor.Conn{PID: 77, Local: "", Host: "example.com", Port: 443}); !b {
		t.Fatal("unknown listener accepted for a bound program")
	}
	// Unbound programs use any endpoint.
	if b, _ := s.authorize(&monitor.Conn{PID: 5, Local: "127.0.0.1:3687", Host: "example.com", Port: 443}); b {
		t.Fatal("unbound program refused")
	}
}
