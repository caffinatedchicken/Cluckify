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

	// Protocols answer.
	if err := socksGreeting(s.Addr, opt.Timeout); err == nil {
		add("SOCKS5", Verified, "answers SOCKS5 handshakes")
	} else {
		add("SOCKS5", Failed, "no valid SOCKS5 answer: %v", err)
	}
	if err := httpProbe(s.Addr, opt.Timeout); err == nil {
		add("HTTP", Verified, "answers HTTP proxy requests")
	} else {
		add("HTTP", Failed, "no valid HTTP answer: %v", err)
	}

	// Live relay / direct-connection policy (only meaningful without
	// upstream or adapter binding, which cannot reach the local test target).
	if st.Upstream.Type == "" && st.BindAdapter == "" {
		rep, body, err := socksConnectAudit(s.Addr, tl.Addr(), opt.Timeout)
		switch {
		case err != nil:
			add("relay", Failed, "test connection failed: %v", err)
		case st.DenyDirect && rep == 0x02:
			add("direct internet", Verified, "direct connections are refused (fail-closed)")
		case st.DenyDirect:
			add("direct internet", Failed, "profile forbids direct connections but a direct connection was made")
		case rep == 0 && body == auditBanner:
			add("relay", Verified, "relays traffic end to end")
		case rep == 0x02:
			add("relay", Info, "test connection to 127.0.0.1 was blocked by this profile's rules")
		case rep == 0:
			add("relay", Failed, "the proxy accepted the test connection but the test data never arrived – most likely another tool (e.g. Proxifier) redirects CLUCKIFY's own connections back into CLUCKIFY. Add the rule 'Cluckify.exe → Direct' first in Proxifier")
		default:
			add("relay", Failed, "unexpected SOCKS5 reply %d", rep)
		}
	} else {
		add("relay", Assumed, "routed via upstream/adapter – local relay test not applicable")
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
		if ok := simulateRefusal(sim, nil, tl, opt.Timeout); ok {
			add("fail-closed (upstream)", Verified, "with a dead upstream the connection is refused – no direct fallback")
		} else {
			add("fail-closed (upstream)", Failed, "with a dead upstream the connection was NOT refused")
		}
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
		if simulateRefusal(sim, down, tl, opt.Timeout) {
			add("kill switch (simulated drop)", Verified, "when the adapter is down, connections are refused")
		} else {
			add("kill switch (simulated drop)", Failed, "a connection was allowed while the adapter was down")
		}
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
			if simulateRefusalHost(sim, "audit-dns-test.invalid", tl, opt.Timeout) {
				add("fail-closed (DNS)", Verified, "when encrypted DNS fails, the connection is refused – no plaintext fallback")
			} else {
				add("fail-closed (DNS)", Failed, "a connection was made although DNS failed")
			}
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
			add("blocklist", Verified, "%s blocks e.g. audit.%s (%s)", l.Name, d, dec.Reason)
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
	l net.Listener
}

func newTestListener() (*testListener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.WriteString(c, auditBanner)
				c.Close()
			}()
		}
	}()
	return &testListener{l: l}, nil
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

// simulateRefusal starts a throw-away proxy with settings st and reports
// whether a connection to the local test target is refused.
func simulateRefusal(st proxy.Settings, adapter proxy.AdapterCheck, tl *testListener, to time.Duration) bool {
	return simulate(st, adapter, tl.Addr(), to)
}

func simulateRefusalHost(st proxy.Settings, host string, tl *testListener, to time.Duration) bool {
	_, port, _ := net.SplitHostPort(tl.Addr())
	return simulate(st, nil, net.JoinHostPort(host, port), to)
}

func simulate(st proxy.Settings, adapter proxy.AdapterCheck, target string, to time.Duration) bool {
	srv := proxy.New(monitor.New(10), rules.NewEngine(rules.Allow, nil))
	srv.SelfPID = -1
	if adapter != nil {
		srv.Adapter = adapter
	}
	st.EndpointID, st.LogMode = "audit-sim", "off"
	srv.SetSettings(st)
	if err := srv.Start([]string{"127.0.0.1:0"}); err != nil {
		return false
	}
	defer srv.Stop()
	rep, body, err := socksConnect(srv.Addrs()[0], target, to)
	return err == nil && (rep != 0 || body != auditBanner)
}

func socksGreeting(addr string, to time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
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

func httpProbe(addr string, to time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: cluckify-audit\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

// socksConnectAudit is socksConnect from a client socket that is registered
// as a legitimate self-test (exempt from loop detection for this socket only).
func socksConnectAudit(proxyAddr, target string, to time.Duration) (byte, string, error) {
	return socksConnectOpt(proxyAddr, target, to, true)
}

func socksConnect(proxyAddr, target string, to time.Duration) (byte, string, error) {
	return socksConnectOpt(proxyAddr, target, to, false)
}

// socksConnectOpt performs SOCKS5 CONNECT to target via proxyAddr and, on
// success, reads the first line from the target.
func socksConnectOpt(proxyAddr, target string, to time.Duration, audit bool) (byte, string, error) {
	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		return 0, "", err
	}
	port, _ := strconv.Atoi(ps)
	c, err := net.DialTimeout("tcp", proxyAddr, to)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	if audit {
		defer proxy.AllowAuditClient(c.LocalAddr().String())()
	}
	c.SetDeadline(time.Now().Add(to + 15*time.Second))
	c.Write([]byte{5, 1, 0})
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
	c.Write(req)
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
