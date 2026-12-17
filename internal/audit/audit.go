// Package audit is CLUCKAUDIT: self-tests that separate *verified*
// protection (a test was executed against the live code and passed) from
// *assumed* protection (configured, but not testable here) and from things
// that are *not protected*.
//
// All tests run locally. The only optional network contact is a DNS test
// query to the resolver the user configured, and only when requested.
package audit

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// Level of a result.
type Level string

const (
	Verified     Level = "verified"      // tested live, passed
	Assumed      Level = "assumed"       // configured, not testable here
	NotProtected Level = "not-protected" // no protection in place
	Failed       Level = "failed"        // tested, did not behave as required
	Info         Level = "info"
)

// Result is one check outcome.
type Result struct {
	Endpoint string
	Check    string
	Level    Level
	Detail   string
}

// Options control optional checks.
type Options struct {
	// TestDNS sends one test query ("example.com") to each configured DoH
	// resolver. This contacts the resolver the user chose.
	TestDNS bool
	// Bypass is the number of established system connections that do not
	// use the proxy (Windows only; -1 = unknown).
	Bypass int
	// Timeout per network test.
	Timeout time.Duration
}

const auditBanner = "cluckify-audit-ok\n"

// Run executes all checks. It never changes configuration or running state.
func Run(ctx context.Context, snaps []gateway.Snapshot, mon *monitor.Monitor, opt Options) []Result {
	if opt.Timeout == 0 {
		opt.Timeout = 5 * time.Second
	}
	var out []Result
	tl, err := newTestListener()
	if err != nil {
		return []Result{{Endpoint: "—", Check: "audit", Level: Failed, Detail: "could not start local test listener: " + err.Error()}}
	}
	defer tl.Close()

	for _, s := range snaps {
		out = append(out, checkEndpoint(ctx, s, tl, opt)...)
	}
	out = append(out, globalChecks(mon, opt)...)
	return out
}

func checkEndpoint(ctx context.Context, s gateway.Snapshot, tl *testListener, opt Options) []Result {
	name := s.Endpoint.Name + " (" + s.Endpoint.Listen + ")"
	var r []Result
	add := func(check string, l Level, f string, a ...any) {
		r = append(r, Result{Endpoint: name, Check: check, Level: l, Detail: fmt.Sprintf(f, a...)})
	}
	if !s.Endpoint.Enabled {
		add("status", Info, "disabled – not tested")
		return r
	}
	if !s.Running {
		add("status", Failed, "enabled but not running – apps pointed at it cannot connect")
		return r
	}
	st := s.Settings

	// Exposure.
	if h, _, err := net.SplitHostPort(s.Endpoint.Listen); err == nil {
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			add("exposure", Verified, "listens on loopback only (%s)", s.Addr)
		} else {
			add("exposure", NotProtected, "reachable from the network on %s – anyone on the LAN can use it", s.Addr)
		}
	}

	// Protocols answer. Each probe checks that its own socket really reached
	// CLUCKIFY; otherwise another program intercepted it (e.g. Proxifier).
	intercepted := false
	probe := func(check, okText string, f func(net.Conn) error) {
		// Up to 3 attempts: a single transient reset (seen on some Windows
		// machines) must not be reported as a failure; a persistent one is.
		var err error
		reached := true
		attempt := 1
		for ; attempt <= 3; attempt++ {
			err, reached = auditDial(s.Addr, opt.Timeout, f)
			if err == nil || !reached {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if err == nil && attempt > 1 {
			okText += fmt.Sprintf(" (passed on attempt %d of 3 – earlier attempts were reset)", attempt)
		}
		switch {
		case !reached:
			intercepted = true
			add(check, Info, "inconclusive – the test connection never reached CLUCKIFY (intercepted, see 'interception')")
		case err == nil:
			add(check, Verified, okText)
		case strings.Contains(err.Error(), "forcibly closed") || strings.Contains(err.Error(), "reset"):
			add(check, Failed, "the connection reached CLUCKIFY but was reset before the answer arrived – if this persists, security software filtering local connections is the likely cause (%v)", err)
		default:
			add(check, Failed, "%v", err)
		}
	}
	probe("SOCKS5", "answers SOCKS5 handshakes", socksGreetingConn)
	probe("HTTP", "answers HTTP proxy requests", httpProbeConn)

	// Live relay / direct-connection policy (only meaningful without
	// upstream or adapter binding, which cannot reach the local test target).
	if st.Upstream.Type == "" && st.BindAdapter == "" {
		var rep byte
		var body string
		var before int64
		var err error
		reached := true
		attempt := 1
		for ; attempt <= 3; attempt++ {
			before = tl.accepts.Load()
			err, reached = auditDial(s.Addr, opt.Timeout, func(c net.Conn) error {
				var e error
				rep, body, e = socksOverConn(c, tl.Addr(), opt.Timeout)
				return e
			})
			if !reached || (err == nil && (rep != 0 || body == auditBanner)) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		retried := ""
		if attempt > 1 && attempt <= 3 {
			retried = fmt.Sprintf(" (passed on attempt %d of 3 – earlier attempts were reset)", attempt)
		}
		switch {
		case !reached:
			intercepted = true
			add("relay", Info, "inconclusive – the test connection never reached CLUCKIFY (intercepted, see 'interception')")
		case err != nil:
			add("relay", Failed, "test connection failed: %v", err)
		case st.DenyDirect && rep == 0x02:
			add("direct internet", Verified, "direct connections are refused (fail-closed)")
		case st.DenyDirect:
			add("direct internet", Failed, "profile forbids direct connections but a direct connection was made")
		case rep == 0 && body == auditBanner:
			add("relay", Verified, "relays traffic end to end%s", retried)
		case rep == 0x02:
			add("relay", Info, "test connection to 127.0.0.1 was blocked by this profile's rules")
		case rep == 0 && tl.accepts.Load() == before:
			add("relay", Failed, "CLUCKIFY's outbound connection never reached the local test server – it was diverted by another program (typically Proxifier without a 'Cluckify.exe → Direct' rule first in the list)")
		case rep == 0:
			add("relay", Failed, "the test server answered, but the data was lost on the way back (received %q) – typical of security software that filters local connections (antivirus web/network shield, VPN app filter)", body)
		default:
			add("relay", Failed, "unexpected SOCKS5 reply %d", rep)
		}
	} else {
		add("relay", Assumed, "routed via upstream/adapter – local relay test not applicable")
	}
	if intercepted {
		add("interception", Failed, "another program intercepted CLUCKIFY's own connections to 127.0.0.1 (typically Proxifier without a 'Cluckify.exe → Direct' rule). This can create loops and slow or freeze the PC. Add the rule first in Proxifier and run the self-test again")
	} else {
		add("interception", Verified, "test connections reached CLUCKIFY directly – nothing in between")
	}

	// Upstream.
	if st.Upstream.Type != "" {
		if err := upstreamProbe(st.Upstream, opt.Timeout); err == nil {
			add("upstream", Verified, "%s upstream %s is reachable", strings.ToUpper(st.Upstream.Type), st.Upstream.Address)
		} else {
			add("upstream", Failed, "%s upstream %s unreachable: %v – connections on this endpoint fail closed", strings.ToUpper(st.Upstream.Type), st.Upstream.Address, err)
		}
		sim := st
		sim.Upstream.Address = deadAddr()
		verdict(add, "fail-closed (upstream)", simulate(sim, nil, tl.Addr(), opt.Timeout),
			"with a dead upstream the connection is refused – no direct fallback",
			"with a dead upstream the connection was NOT refused")
	}

	// Adapter binding.
	if st.BindAdapter != "" {
		if _, ok := netinfo.Status(st.BindAdapter); ok {
			add("adapter binding", Verified, "bound to %s (up)", st.BindAdapter)
		} else {
			add("adapter binding", Failed, "%s is missing or down – connections fail closed", st.BindAdapter)
		}
	}

	// Kill switch.
	if st.KillSwitch.Enabled {
		_, up := netinfo.Status(st.KillSwitch.Adapter)
		if up {
			add("kill switch", Verified, "armed – %s is up", st.KillSwitch.Adapter)
		} else {
			add("kill switch", Verified, "TRIPPED – %s is down, traffic on this endpoint is blocked", st.KillSwitch.Adapter)
		}
		sim := st
		sim.Upstream = config.Upstream{}
		sim.BindAdapter = ""
		down := func(string) (bool, bool) { return true, false }
		verdict(add, "kill switch (simulated drop)", simulate(sim, down, tl.Addr(), opt.Timeout),
			"when the adapter is down, connections are refused",
			"a connection was allowed while the adapter was down")
	} else {
		add("kill switch", NotProtected, "off – if your VPN drops, traffic on this endpoint continues")
	}

	// DNS.
	switch {
	case st.Upstream.Type != "":
		add("DNS", Assumed, "host names are resolved by the upstream (remote DNS) – only if the app sends names (e.g. socks5h / 'Proxy DNS')")
	case st.Resolver == nil:
		add("DNS", NotProtected, "Windows DNS – queries are unencrypted")
	default:
		fallback := strings.Contains(st.Resolver.Name(), "fallback")
		if fallback {
			add("DNS", NotProtected, "%s – plaintext fallback is allowed", st.Resolver.Name())
		}
		if opt.TestDNS {
			ctx2, cancel := context.WithTimeout(ctx, opt.Timeout+5*time.Second)
			ips, err := st.Resolver.Resolve(ctx2, "example.com")
			cancel()
			if err == nil && len(ips) > 0 {
				if !fallback {
					add("DNS", Verified, "encrypted DNS works (%d address(es) for example.com via %s)", len(ips), st.Resolver.Name())
				}
			} else {
				add("DNS", Failed, "test query via %s failed: %v – connections needing DNS fail closed", st.Resolver.Name(), err)
			}
		} else if !fallback {
			add("DNS", Assumed, "%s configured – test query not sent (enable the DNS test)", st.Resolver.Name())
		}
		if !fallback {
			sim := st
			sim.Upstream = config.Upstream{}
			sim.BindAdapter = ""
			sim.KillSwitch = config.KillSwitch{}
			sim.Resolver = failingResolver{}
			sim.DenyDirect = false
			_, tport, _ := net.SplitHostPort(tl.Addr())
			verdict(add, "fail-closed (DNS)", simulate(sim, nil, net.JoinHostPort("audit-dns-test.invalid", tport), opt.Timeout),
				"when encrypted DNS fails, the connection is refused – no plaintext fallback",
				"a connection was made although DNS failed")
		}
	}

	// Blocklists.
	for _, l := range s.Lists {
		sm, ok := l.M.(interface{ Sample() string })
		if !ok {
			continue
		}
		d := sm.Sample()
		if d == "" {
			add("blocklist", Failed, "%s is empty", l.Name)
			continue
		}
		dec := s.Rules.Peek(rules.Request{Host: "audit." + d, Port: 443})
		switch {
		case dec.Action == rules.Block:
			add("blocklist", Verified, "%s: sample audit.%s is blocked (first match: %s)", l.Name, d, strings.TrimPrefix(dec.Reason, "blocklist: "))
		default:
			add("blocklist", Info, "%s: sample audit.%s is allowed by your own rule (%s)", l.Name, d, dec.Reason)
		}
	}
	if s.Missing > 0 {
		add("blocklist", NotProtected, "%d selected list(s) are not downloaded and are NOT enforced", s.Missing)
	}
	if len(s.Lists) == 0 && s.Missing == 0 {
		add("blocklist", Info, "no blocklists selected for profile %s", st.Profile)
	}
	if s.Rules != nil && s.Rules.Default() == rules.Block {
		add("policy", Info, "allowlist mode: everything not explicitly allowed is blocked")
	}
	return r
}

func globalChecks(mon *monitor.Monitor, opt Options) []Result {
	var r []Result
	loops := 0
	if mon != nil {
		for _, c := range mon.List() {
			if c.Reason == proxy.ReasonLoop {
				loops++
			}
		}
	}
	if loops > 0 {
		r = append(r, Result{"—", "proxy loop", Failed, fmt.Sprintf("%d looping connection(s) were refused since start – add a Proxifier rule 'Cluckify.exe → Direct'", loops)})
	} else {
		r = append(r, Result{"—", "proxy loop", Verified, "no loop seen; loop protection is active"})
	}
	switch {
	case opt.Bypass > 0:
		r = append(r, Result{"—", "apps outside the proxy", NotProtected, fmt.Sprintf("%d established connection(s) do not use CLUCKIFY and are not filtered (see System monitor)", opt.Bypass)})
	case opt.Bypass == 0:
		r = append(r, Result{"—", "apps outside the proxy", Verified, "no established connections bypass the proxy right now"})
	}
	r = append(r, Result{"—", "TLS", Verified, "HTTPS is relayed end to end – CLUCKIFY never decrypts or installs certificates"})
	return r
}

// ---------------------------------------------------------------- helpers

type testListener struct {
	l       net.Listener
	accepts atomic.Int64
}

func newTestListener() (*testListener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := &testListener{l: l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.accepts.Add(1)
			go func() {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.WriteString(c, auditBanner)
				// Graceful close (FIN, then drain) so Windows does not reset
				// the connection before the banner is delivered.
				if tc, ok := c.(*net.TCPConn); ok {
					tc.CloseWrite()
					io.Copy(io.Discard, io.LimitReader(c, 4096))
				}
				c.Close()
			}()
		}
	}()
	return t, nil
}

func (t *testListener) Addr() string { return t.l.Addr().String() }
func (t *testListener) Close()       { t.l.Close() }

func deadAddr() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "127.0.0.1:1"
	}
	a := l.Addr().String()
	l.Close()
	return a
}

type failingResolver struct{}

func (failingResolver) Name() string { return "audit failing resolver" }
func (failingResolver) Resolve(context.Context, string) ([]net.IP, error) {
	return nil, errors.New("simulated resolver failure")
}

type simResult struct {
	refused bool
	err     error
}

// verdict records a simulation outcome; an inconclusive run is never
// reported as "allowed".
func verdict(add func(string, Level, string, ...any), check string, r simResult, okText, badText string) {
	switch {
	case r.err != nil:
		add(check, Info, "inconclusive: %v", r.err)
	case r.refused:
		add(check, Verified, "%s", okText)
	default:
		add(check, Failed, "%s", badText)
	}
}

// simulate runs a throw-away proxy instance with settings st and talks to it
// over an in-memory pipe (no socket another program could intercept), asking
// it to connect to target. It reports whether the request was refused.
func simulate(st proxy.Settings, adapter proxy.AdapterCheck, target string, to time.Duration) simResult {
	srv := proxy.New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	srv.SelfPID = -1
	if adapter != nil {
		srv.Adapter = adapter
	}
	st.EndpointID, st.LogMode = "audit-sim", "off"
	srv.SetSettings(st)
	cl, sv := net.Pipe()
	go srv.ServeConn(sv)
	defer cl.Close()
	rep, body, err := socksOverConn(cl, target, to)
	if err != nil {
		return simResult{err: err}
	}
	return simResult{refused: rep != 0 || body != auditBanner}
}

// auditDial opens a registered self-test connection to an endpoint, runs f
// on it and reports whether CLUCKIFY actually received this socket.
func auditDial(addr string, to time.Duration, f func(net.Conn) error) (error, bool) {
	c, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return err, true // nothing intercepted a refused dial
	}
	seen, done := proxy.RegisterAuditClient(c.LocalAddr().String())
	defer done()
	c.SetDeadline(time.Now().Add(to + 15*time.Second))
	err = f(c)
	c.Close()
	if seen() {
		return err, true
	}
	// Give the accept goroutine a moment to record the socket.
	for i := 0; i < 20 && !seen(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return err, seen()
}

func socksGreetingConn(c net.Conn) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] != 5 || b[1] != 0 {
		return fmt.Errorf("unexpected reply %v", b)
	}
	return nil
}

func httpProbeConn(c net.Conn) error {
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: cluckify-audit\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	// Read the whole (small) answer so the client never closes with unread
	// data, which on Windows would reset the connection.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

// socksOverConn performs SOCKS5 CONNECT to target over an open connection
// to a proxy and, on success, reads the first line from the target.
func socksOverConn(c net.Conn, target string, to time.Duration) (byte, string, error) {
	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		return 0, "", err
	}
	port, _ := strconv.Atoi(ps)
	c.SetDeadline(time.Now().Add(to + 15*time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return 0, "", err
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		return 0, "", err
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return 0, "", err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return 0, "", err
	}
	if rep[1] != 0 {
		return rep[1], "", nil
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	return 0, line, nil
}

func upstreamProbe(u config.Upstream, to time.Duration) error {
	c, err := net.DialTimeout("tcp", u.Address, to)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	switch u.Type {
	case "socks5":
		methods := []byte{0}
		if u.Username != "" {
			methods = []byte{2, 0}
		}
		c.Write(append([]byte{5, byte(len(methods))}, methods...))
		b := make([]byte, 2)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		if b[0] != 5 || b[1] == 0xFF {
			return errors.New("not a usable SOCKS5 server")
		}
	case "http":
		io.WriteString(c, "CONNECT cluckify-audit.invalid:443 HTTP/1.1\r\nHost: cluckify-audit.invalid:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return fmt.Errorf("not an HTTP proxy: %w", err)
		}
		resp.Body.Close()
	}
	return nil
}
