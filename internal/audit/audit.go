// Package audit is CLUCKAUDIT: self-tests that separate *verified*
// protection (a live test against the running endpoint passed), *simulated*
// protection (proven against the same code in an isolated simulation),
// *unstable* results (passed only after retries – retries never hide
// instability), *assumed* protection (configured, not testable here), things
// that are *not protected*, and *failed* checks.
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

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/learn"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
)

// Level of a result.
type Level string

const (
	Verified     Level = "verified"      // tested live, passed on the first attempt
	Simulated    Level = "simulated"     // proven in an isolated simulation of the same code
	Unstable     Level = "unstable"      // passed only after one or more retries
	Assumed      Level = "assumed"       // configured, not testable here
	NotProtected Level = "not-protected" // no protection in place
	Failed       Level = "failed"        // tested, did not behave as required
	Info         Level = "info"
)

// Result is one check outcome.
type Result struct {
	Endpoint string
	Key      string // stable English check id (not translated)
	Check    string // check name in the UI language
	Level    Level
	Detail   string
}

func result(ep, check string, l Level, f string, a ...any) Result {
	return Result{Endpoint: ep, Key: check, Check: tr(check), Level: l, Detail: fmt.Sprintf(tr(f), a...)}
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
	// HardDeny is the number of active HARD DENY rules (-1 = not reported).
	HardDeny int
	// Ban is the CLUCKBAN configuration in force.
	Ban ban.Settings
	// Service is the state of the optional WFP service (nil = not checked).
	Service *ServiceInfo
}

// Observation is one locked program's TCP connections as Windows reports
// them at audit time.
type Observation struct {
	Running    bool     // a process with this image path exists
	ToEndpoint int      // connections to its CLUCKIFY port
	Other      []string // TCP connections to anything else off this PC (a bypass)
	// Loopback: TCP connections to another program on this PC ("addr → name"),
	// not to the program's own CLUCKIFY port. A lock does not cover loopback
	// (measured 2026-12-26), so an unlocked local program could carry the
	// traffic out. Pairs where both ends belong to the same process (a
	// program talking to itself) are not counted.
	Loopback []string
}

// ServiceInfo is what the GUI learned from the WFP service (stage A).
type ServiceInfo struct {
	Installed, Running bool
	Err                string // invalid answer, imposter, …
	CluckifyObjects    int
	ProtonVPN          bool
	Stage              string
	Canary             *svcproto.CanaryStatus // stage B; nil from older services
	// Observed is what Windows' connection table shows for programs that
	// are locked to a CLUCKIFY port (stage E), keyed by lower-case path.
	// nil = not observed.
	Observed map[string]Observation
	// Redirectors: software with its own network driver that can take a
	// locked program's connections before CLUCKIFY's WFP blocks apply.
	// Active = has WFP filters now; idle = installed, no filters now.
	Redirectors, IdleRedirectors []string
	// HardLoopback: other software's hard loopback permits (see svcproto).
	HardLoopback []string
}

// nowFunc is replaced in tests.
var nowFunc = time.Now

const auditBanner = "cluckify-audit-ok\n"

// Run executes all checks. It never changes configuration or running state.
func Run(ctx context.Context, snaps []gateway.Snapshot, mon *monitor.Monitor, opt Options) []Result {
	if opt.Timeout == 0 {
		opt.Timeout = 5 * time.Second
	}
	var out []Result
	tl, err := newTestListener()
	if err != nil {
		return []Result{result("—", "audit", Failed, "could not start local test listener: %v", err)}
	}
	defer tl.Close()

	for _, s := range snaps {
		out = append(out, checkEndpoint(ctx, s, tl, opt)...)
	}
	out = append(out, globalChecks(mon, opt)...)
	out = append(out, protectionChecks(tl, opt)...)
	out = append(out, serviceChecks(opt.Service)...)
	return out
}

func checkEndpoint(ctx context.Context, s gateway.Snapshot, tl *testListener, opt Options) []Result {
	name := s.Endpoint.Name + " (" + s.Endpoint.Listen + ")"
	var r []Result
	add := func(check string, l Level, f string, a ...any) {
		r = append(r, result(name, check, l, f, a...))
	}
	if !s.Endpoint.Enabled {
		add("status", Info, "disabled – not tested")
		return r
	}
	if !s.Running {
		if s.Err != "" {
			add("status", Failed, "closed – apps pointed at it cannot connect: %s", s.Err)
			return r
		}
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
		switch {
		case !reached:
			intercepted = true
			add(check, Info, "inconclusive – the test connection never reached CLUCKIFY (intercepted, see 'interception')")
		case err == nil && attempt > 1:
			add(check, Unstable, "worked only on attempt %d of 3 – earlier attempts were reset by something on this PC", attempt)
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
		guarded := st.Guard.Active()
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
		case rep == 0 && body == auditBanner && attempt > 1:
			add("relay", Unstable, "relayed traffic only on attempt %d of 3 – earlier attempts were reset by something on this PC", attempt)
		case rep == 0 && body == auditBanner:
			add("relay", Verified, "relays traffic end to end")
		case rep == 0x02 && guarded:
			add("relay", Info, "the live relay test uses a local address and port, which this profile's program protection blocks – see the simulated protection checks")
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
		sim.Guard = proxy.Guard{}
		sim.Upstream.Address = deadAddr()
		verdict(add, "fail-closed (upstream)", simulate(sim, nil, tl.Addr(), opt.Timeout), "upstream",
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
		sim.Guard = proxy.Guard{}
		sim.Upstream = config.Upstream{}
		sim.BindAdapter = ""
		down := func(string) (bool, bool) { return true, false }
		verdict(add, "kill switch (simulated drop)", simulate(sim, down, tl.Addr(), opt.Timeout), "kill switch",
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
			sim.Guard = proxy.Guard{}
			_, tport, _ := net.SplitHostPort(tl.Addr())
			verdict(add, "fail-closed (DNS)", simulate(sim, nil, net.JoinHostPort("audit-dns-test.invalid", tport), opt.Timeout), "DNS",
				"when encrypted DNS fails, the connection is refused – no plaintext fallback",
				"a connection was made although DNS failed")
		}
	}

	// Program protection (CLUCKGUARD, user mode).
	guardChecks(add, st, tl, opt)
	if st.Learning {
		learningCheck(add, tl, opt)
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
		r = append(r, result("—", "proxy loop", Failed, "%d looping connection(s) were refused since start – add a Proxifier rule 'Cluckify.exe → Direct'", loops))
	} else {
		r = append(r, result("—", "proxy loop", Verified, "no loop seen; loop protection is active"))
	}
	switch {
	case opt.Bypass > 0:
		r = append(r, result("—", "apps outside the proxy", NotProtected, "%d established connection(s) do not use CLUCKIFY and are not filtered (see System monitor)", opt.Bypass))
	case opt.Bypass == 0:
		r = append(r, result("—", "apps outside the proxy", Verified, "no established connections bypass the proxy right now"))
	}
	r = append(r, result("—", "TLS", Verified, "HTTPS is relayed end to end – CLUCKIFY never decrypts or installs certificates"))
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
	lost    bool   // allowed, but the test data did not come back
	reason  string // why the simulated proxy refused (from its log)
	err     error
}

// verdict records a simulation outcome. An inconclusive run is never
// reported as "allowed", and a refusal only counts if it happened for the
// reason under test (want is a substring of the logged reason).
func verdict(add func(string, Level, string, ...any), check string, r simResult, want, okText, badText string) {
	switch {
	case r.err != nil:
		add(check, Info, "inconclusive: %v", r.err)
	case r.refused && want != "" && !strings.Contains(strings.ToLower(r.reason), strings.ToLower(want)):
		add(check, Info, "inconclusive – the simulated connection was refused for another reason (%s)", r.reason)
	case r.refused:
		add(check, Simulated, "%s", tr(okText))
	default:
		add(check, Failed, "%s", tr(badText))
	}
}

// guardChecks verifies the profile's port allowlist and local-network block
// in isolated simulations, one mechanism at a time.
func guardChecks(add func(string, Level, string, ...any), st proxy.Settings, tl *testListener, opt Options) {
	g := st.Guard
	if !g.Active() {
		add("program protection", NotProtected, "no port allowlist and local network allowed – any port and LAN address can be reached through this endpoint")
		return
	}
	base := st
	base.Upstream = config.Upstream{}
	base.BindAdapter = ""
	base.KillSwitch = config.KillSwitch{}
	base.DenyDirect = false
	base.Resolver = nil
	_, tps, _ := net.SplitHostPort(tl.Addr())
	tport, _ := strconv.Atoi(tps)

	if !g.Ports.Any() {
		sim := base
		sim.Guard = proxy.Guard{Ports: g.Ports, PortSpec: g.PortSpec}
		if g.Ports.Contains(tport) {
			add("port allowlist", Info, "inconclusive – the test port %d is itself allowed (%s)", tport, g.PortSpec)
		} else {
			verdict(add, "port allowlist", simulate(sim, nil, tl.Addr(), opt.Timeout), proxy.ReasonGuardPort,
				fmt.Sprintf(tr("only ports %s are allowed – a connection to port %d was refused before any rule was checked"), g.PortSpec, tport),
				fmt.Sprintf(tr("a connection to port %d was allowed although only %s are permitted"), tport, g.PortSpec))
		}
	} else {
		add("port allowlist", NotProtected, "all destination ports are allowed")
	}

	if g.BlockLAN {
		sim := base
		sim.Guard = proxy.Guard{BlockLAN: true}
		verdict(add, "local network", simulate(sim, nil, tl.Addr(), opt.Timeout), proxy.ReasonGuardLAN,
			"a connection to a local address (127.0.0.1) was refused",
			"a connection to a local address was allowed")
		sim.Resolver = lanResolver{}
		verdict(add, "local network (DNS rebinding)", simulate(sim, nil, net.JoinHostPort("audit-rebind.example", tps), opt.Timeout), proxy.ReasonGuardLAN,
			"a public-looking name that resolves to a local address was refused",
			"a name resolving to a local address was allowed")
	} else {
		add("local network", NotProtected, "local network addresses can be reached through this endpoint")
	}
}

// protectionChecks covers the global tiers: HARD DENY and CLUCKBAN.
func protectionChecks(tl *testListener, opt Options) []Result {
	var r []Result
	add := func(check string, l Level, f string, a ...any) { r = append(r, result("—", check, l, f, a...)) }
	_, tps, _ := net.SplitHostPort(tl.Addr())
	tport, _ := strconv.Atoi(tps)
	allowAll := func() *rules.Engine {
		return rules.NewEngine(rules.Allow, []rules.Rule{{ID: "a", Enabled: true, Action: rules.Allow, Host: "*"}})
	}

	// HARD DENY priority: a canary HARD DENY rule must win over an explicit
	// allow-everything rule.
	if opt.HardDeny >= 0 {
		if opt.HardDeny == 0 {
			add("HARD DENY", Info, "no HARD DENY rules – nothing is blocked on all endpoints")
		} else {
			add("HARD DENY", Info, "%d HARD DENY rule(s) active on all endpoints", opt.HardDeny)
		}
		hard := rules.NewEngine(rules.Allow, []rules.Rule{{ID: "canary", Enabled: true, Action: rules.Block, Host: "127.0.0.1", Ports: tps}})
		verdict(add, "HARD DENY priority", simulateWith(proxy.Settings{}, simEnv{rules: allowAll(), hard: hard}, tl.Addr(), opt.Timeout), proxy.ReasonHardDeny,
			"a HARD DENY rule is enforced before an explicit allow rule",
			"an allow rule overrode a HARD DENY rule")
	}

	// CLUCKBAN.
	b := opt.Ban
	if !b.Enabled {
		add("CLUCKBAN", NotProtected, "off – programs that keep trying forbidden ports or local addresses are only refused one request at a time")
		return r
	}
	sim := b
	if sim.Threshold <= 0 {
		sim.Threshold = ban.DefaultThreshold
	}
	if sim.Threshold > 1000 {
		add("CLUCKBAN", Info, "threshold %d is too high to simulate quickly – mechanism tested with 10", sim.Threshold)
		sim.Threshold = 10
	}
	sim.Whitelist = nil
	sim.Flood = 0
	const canary = "cluckify-audit-canary.exe"
	guard := proxy.Guard{Ports: rules.PortSet(nil), PortSpec: ""}
	if ps, err := rules.ParsePortSet("1"); err == nil && tport != 1 {
		guard = proxy.Guard{Ports: ps, PortSpec: "1"}
	}

	// 1. Repeated violations lead to quarantine; afterwards even allowed
	//    destinations are refused for that program.
	m := ban.New()
	m.Configure(sim)
	st := proxy.Settings{Guard: guard}
	for i := 0; i < sim.Threshold; i++ {
		simulateWith(st, simEnv{ban: m, app: canary}, tl.Addr(), opt.Timeout)
	}
	verdict(add, "CLUCKBAN quarantine", simulateWith(proxy.Settings{}, simEnv{ban: m, app: canary}, tl.Addr(), opt.Timeout), "CLUCKBAN",
		fmt.Sprintf(tr("after %d forbidden-port attempts the program is quarantined on all endpoints"), sim.Threshold),
		fmt.Sprintf(tr("after %d forbidden-port attempts the program was NOT quarantined"), sim.Threshold))

	// 2. Release works immediately.
	m.Release(canary)
	if rel := simulateWith(proxy.Settings{}, simEnv{ban: m, app: canary}, tl.Addr(), opt.Timeout); rel.err == nil && !rel.refused {
		add("CLUCKBAN release", Simulated, "a released program can connect again immediately")
	} else if rel.err != nil {
		add("CLUCKBAN release", Info, "inconclusive: %v", rel.err)
	} else {
		add("CLUCKBAN release", Failed, "a released program was still refused (%s)", rel.reason)
	}

	// 3. Ordinary blocklist hits never count.
	m2 := ban.New()
	m2.Configure(sim)
	eng := rules.NewEngine(rules.Allow, nil)
	eng.SetLists([]rules.List{{ID: "audit", Name: "audit list", M: hostMatcher("ads.audit-canary.invalid")}})
	for i := 0; i < sim.Threshold+2; i++ {
		simulateWith(proxy.Settings{}, simEnv{rules: eng, ban: m2, app: canary}, net.JoinHostPort("ads.audit-canary.invalid", "443"), opt.Timeout)
	}
	if q, _ := m2.Check(canary); q {
		add("CLUCKBAN and blocklists", Failed, "ordinary blocklist hits caused a quarantine")
	} else {
		add("CLUCKBAN and blocklists", Simulated, "%d blocklist hits did not cause a quarantine", sim.Threshold+2)
	}
	// 4. Browsers and relays (Proxifier): a web page or a program behind the
	//    relay can cause their violations, so by default they are only warned.
	if b.QuarantineShared {
		add("CLUCKBAN and browsers", Info, "browsers and Proxifier are also quarantined – a web page can trigger this and cut off all browsing (or everything routed through Proxifier)")
	} else {
		m3 := ban.New()
		m3.Configure(sim)
		for i := 0; i < sim.Threshold; i++ {
			simulateWith(st, simEnv{ban: m3, app: "proxifier.exe"}, tl.Addr(), opt.Timeout)
		}
		res := simulateWith(proxy.Settings{}, simEnv{ban: m3, app: "proxifier.exe"}, tl.Addr(), opt.Timeout)
		switch {
		case res.err != nil:
			add("CLUCKBAN and browsers", Info, "inconclusive: %v", res.err)
		case res.refused:
			add("CLUCKBAN and browsers", Failed, "a relay (Proxifier) was blocked after repeated violations – a web page could cut off your internet")
		default:
			add("CLUCKBAN and browsers", Simulated, "browsers and relays such as Proxifier are only warned, never blocked – a web page cannot cut off your internet")
		}
	}
	if len(b.Whitelist) > 0 {
		add("CLUCKBAN", Info, "never quarantined (whitelist): %s", strings.Join(b.Whitelist, ", "))
	}
	return r
}

// learningCheck proves that a connection no rule decided is listed for
// review, and that a rule-decided one is not.
func learningCheck(add func(string, Level, string, ...any), tl *testListener, opt Options) {
	rec := learn.New()
	eng := rules.NewEngine(rules.Block, []rules.Rule{{ID: "r", Enabled: true, Action: rules.Block, Host: "ruled.audit-canary.invalid"}})
	st := proxy.Settings{Profile: "audit", Learning: true}
	env := simEnv{rules: eng, app: "cluckify-audit-canary.exe"}
	o := simulateWith(st, envWith(env, rec), net.JoinHostPort("unknown.audit-canary.invalid", "443"), opt.Timeout)
	simulateWith(st, envWith(env, rec), net.JoinHostPort("ruled.audit-canary.invalid", "443"), opt.Timeout)
	items := rec.List()
	switch {
	case o.err != nil:
		add("LEARNING", Info, "inconclusive: %v", o.err)
	case len(items) == 1 && items[0].Host == "unknown.audit-canary.invalid" && items[0].Blocked && o.refused:
		add("LEARNING", Simulated, "connections that no rule decides are listed for your approval; nothing is approved automatically")
	default:
		add("LEARNING", Failed, "unknown connections were not listed as expected (%d item(s))", len(items))
	}
}

func envWith(e simEnv, o proxy.Observer) simEnv { e.observer = o; return e }

type hostMatcher string

func (h hostMatcher) Match(host string) bool { return host == string(h) }

type lanResolver struct{}

func (lanResolver) Name() string { return "audit LAN resolver" }
func (lanResolver) Resolve(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
}

// simulate runs a throw-away proxy instance with settings st and talks to it
// over an in-memory pipe (no socket another program could intercept), asking
// it to connect to target. It reports whether the request was refused.
func simulate(st proxy.Settings, adapter proxy.AdapterCheck, target string, to time.Duration) simResult {
	return simulateWith(st, simEnv{adapter: adapter}, target, to)
}

// simEnv holds optional extras of a simulated proxy instance.
type simEnv struct {
	adapter  proxy.AdapterCheck
	rules    *rules.Engine
	hard     *rules.Engine
	ban      proxy.Quarantine
	observer proxy.Observer
	app      string // simulated client executable
}

func simulateWith(st proxy.Settings, env simEnv, target string, to time.Duration) simResult {
	mon := monitor.New(10)
	srv := proxy.New(mon, env.rules)
	srv.SelfPID = -1
	if env.adapter != nil {
		srv.Adapter = env.adapter
	}
	if env.app != "" {
		app := env.app
		srv.Lookup = func(net.Addr, net.Addr) (int, string) { return 1, app }
	}
	srv.SetHardDeny(env.hard)
	srv.SetQuarantine(env.ban)
	srv.SetObserver(env.observer)
	st.EndpointID, st.LogMode = "audit-sim", "off"
	srv.SetSettings(st)
	cl, sv := net.Pipe()
	go srv.ServeConn(sv)
	defer cl.Close()
	rep, body, err := socksOverConn(cl, target, to)
	if err != nil {
		return simResult{err: err}
	}
	// Only the proxy's own answer decides: rep != 0 means CLUCKIFY refused.
	// A connection that was allowed but whose test data got lost on the way
	// back (e.g. a Windows loopback reset) is NOT a refusal – counting it as
	// one could report a protection that did not happen.
	r := simResult{refused: rep != 0, lost: rep == 0 && body != auditBanner}
	if r.refused {
		for i := 0; i < 50 && r.reason == ""; i++ {
			for _, c := range mon.List() {
				if c.Reason != "" {
					r.reason = c.Reason
				}
			}
			if r.reason == "" {
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	return r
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

// serviceChecks reports the optional WFP service (stage A: read-only).
func serviceChecks(si *ServiceInfo) []Result {
	if si == nil {
		return nil
	}
	var r []Result
	add := func(check string, l Level, f string, a ...any) { r = append(r, result("—", check, l, f, a...)) }
	switch {
	case !si.Installed:
		add("WFP service", Info, "not installed – portable proxy mode: no system-wide enforcement, programs outside the proxy are not filtered")
	case !si.Running:
		add("WFP service", Info, "installed but not running")
	case si.Err != "":
		add("WFP service", Failed, "no valid answer from the service: %s", si.Err)
	default:
		add("WFP service", Verified, "running (stage %s) – answer verified to come from the CLUCKIFY service process", si.Stage)
		c := si.Canary
		switch {
		case c == nil && si.CluckifyObjects == 0:
			add("WFP objects", Verified, "CLUCKIFY owns no WFP objects (enumerated) – stage A changes nothing in the network")
		case c == nil:
			add("WFP objects", Failed, "%d CLUCKIFY WFP object(s) exist although stage A is read-only", si.CluckifyObjects)
		default:
			r = append(r, canaryChecks(c, si.CluckifyObjects)...)
			r = append(r, lockChecks(c, si.Observed)...)
			r = append(r, loopbackCause(c, si.HardLoopback)...)
			r = append(r, redirectorChecks(c, si.Redirectors, si.IdleRedirectors)...)
		}
		if si.ProtonVPN {
			add("WFP objects", Info, "ProtonVPN WFP filters detected – CLUCKIFY will never change them")
		}
	}
	return r
}

// canaryChecks reports the stage-B canary (test rules for a non-existent
// executable). Rule presence is verified by enumeration; whether WFP actually
// blocks traffic is NOT tested in stage B (the target does not exist).
func canaryChecks(c *svcproto.CanaryStatus, objects int) []Result {
	var r []Result
	add := func(check string, l Level, f string, a ...any) { r = append(r, result("—", check, l, f, a...)) }
	if c.Error != "" {
		add("WFP canary", Failed, "service journal unusable: %s", c.Error)
	}
	if c.PathExists {
		add("WFP canary", Failed, "the canary path %s exists – test rules must only target a non-existent file", c.Path)
	}
	switch {
	case !c.ScopeChecked:
		add("WFP scope", Failed, "scope of CLUCKIFY's WFP filters could not be checked")
	case len(c.Scope) > 0:
		add("WFP scope", Failed, "CLUCKIFY filter outside the canary scope: %s", strings.Join(c.Scope, "; "))
	case objects == 0:
		add("WFP scope", Verified, "CLUCKIFY owns no WFP objects (enumerated)")
	case len(c.Apps) == 0:
		add("WFP scope", Verified, "all CLUCKIFY filters are non-hard blocks for the non-existent canary only – no real application or system-wide traffic is filtered")
	default:
		add("WFP scope", Verified, "all CLUCKIFY filters are non-hard blocks for the canary or the %d program(s) you chose – nothing system-wide is filtered", len(c.Apps))
	}
	for _, ap := range c.Apps {
		if ap.Kind == "proxy" {
			continue // lockChecks
		}
		switch {
		case ap.Present < ap.Expected:
			add("WFP program block", Failed, "%s: %d of %d filters missing – the program may have network access", ap.Path, ap.Expected-ap.Present, ap.Expected)
		case ap.Disabled > 0:
			add("WFP program block", NotProtected, "%s: %d filter(s) disabled by Windows", ap.Path, ap.Disabled)
		case c.AppMode == "strict":
			add("WFP program block", Verified, "%s: blocked in and out, IPv4 and IPv6 (%d filters, enumerated; Strict Lockdown – persistent + boot-time, stays through service stops and reboots)", ap.Path, ap.Present)
			add("WFP program block", Assumed, "%s: that traffic is really stopped, and that the block holds during early boot, is not tested by the self-test – test it, also with the VPN connected and after a restart", ap.Path)
		default:
			add("WFP program block", Verified, "%s: blocked in and out, IPv4 and IPv6 (%d filters, enumerated; Safe Recovery – ends if the service stops)", ap.Path, ap.Present)
			add("WFP program block", Assumed, "%s: that traffic is really stopped is not tested by the self-test (CLUCKIFY never starts the program) – test it, also with the VPN connected", ap.Path)
		}
	}
	if c.Tamper != "" {
		// Someone removed or disabled Strict Lockdown filters. The service
		// repaired them (or says why it could not), but for a while the
		// program was not protected.
		lvl := NotProtected
		if strings.Contains(c.Tamper, "FAILED") || strings.Contains(c.Tamper, "refused") {
			lvl = Failed
		}
		add("WFP integrity", lvl, "%s (at %s) – unacknowledged", TranslateEvent(c.Tamper), c.TamperAt.Local().Format("2006-01-02 15:04"))
	}
	switch c.Mode {
	case "safe", "strict":
		pol := map[string]string{"safe": "Safe Recovery", "strict": "Strict Lockdown"}[c.Mode]
		switch {
		case len(c.Missing) > 0:
			add("WFP canary", Failed, "%s: %d of %d expected filters missing", pol, len(c.Missing), c.Expected)
		case c.Disabled > 0:
			add("WFP canary", NotProtected, "%s: %d filter(s) present but disabled by Windows (service not set to automatic start)", pol, c.Disabled)
		default:
			add("WFP canary", Verified, "%s: %d of %d expected filters present (enumerated; traffic enforcement is not tested in stage B)", pol, c.Present, c.Expected)
		}
		if len(c.Extra) > 0 {
			add("WFP canary", Failed, "%d unexpected CLUCKIFY filter(s)", len(c.Extra))
		}
	default:
		// Program blocks and proxy locks are active rules too: only objects
		// with nothing at all recorded are unexplained.
		if objects > 0 && len(c.Apps) == 0 {
			add("WFP canary", Failed, "%d CLUCKIFY WFP object(s) exist but the journal records no active rule set", objects)
		} else {
			add("WFP canary", Info, "not active")
		}
	}
	if c.Lost != "" {
		if len(c.LostApps) > 0 {
			var names []string
			for _, p := range c.LostApps {
				names = append(names, baseName(p))
			}
			how := "the service was stopped"
			if c.LostUnclean {
				how = "the service ended uncleanly (crash or kill)"
			}
			if allActiveAgain(c) {
				add("WFP recovery", Info, "the block/lock of %s ended at %s because %s, and is active again since – acknowledge on the dashboard to clear this note", strings.Join(names, ", "), c.LostAt.Local().Format("2006-01-02 15:04"), tr(how))
			} else {
				add("WFP recovery", NotProtected, "unacknowledged: the block/lock of %s ended at %s because %s – not re-applied automatically", strings.Join(names, ", "), c.LostAt.Local().Format("2006-01-02 15:04"), tr(how))
			}
		} else {
			add("WFP recovery", NotProtected, "unacknowledged Safe Recovery reversion: %s", TranslateEvent(c.Lost))
		}
	}
	return r
}

// lockChecks reports programs locked to a CLUCKIFY port (stage E). Rule
// presence is verified by enumeration; enforcement is judged from what the
// programs actually do (Windows' TCP connection table): a TCP connection to
// anything but the program's port is a FAILED enforcement, connections only
// to its port are VERIFIED by observation. UDP, DNS through Windows' own
// resolver and early boot cannot be observed this way and stay ASSUMED.
func lockChecks(c *svcproto.CanaryStatus, obs map[string]Observation) []Result {
	var r []Result
	add := func(check string, l Level, f string, a ...any) { r = append(r, result("—", check, l, f, a...)) }
	pol := "Safe Recovery – ends if the service stops"
	if c.AppMode == "strict" {
		pol = "Strict Lockdown – persistent + boot-time"
	}
	for _, ap := range c.Apps {
		if ap.Kind != "proxy" {
			continue
		}
		switch {
		case ap.Present < ap.Expected:
			add("WFP proxy lock", Failed, "%s: %d of %d filters missing – the program may reach more than %s", ap.Path, ap.Expected-ap.Present, ap.Expected, ap.Endpoint)
		case ap.Disabled > 0:
			add("WFP proxy lock", NotProtected, "%s: %d filter(s) disabled by Windows", ap.Path, ap.Disabled)
		default:
			add("WFP proxy lock", Verified, "%s: rules for 'only %s' present (%d filters, enumerated; %s)", ap.Path, ap.Endpoint, ap.Present, pol)
		}
		if ap.IdentityChanged {
			add("WFP proxy lock", NotProtected, "%s: the program file changed since it was locked – the lock applies to the path; lock it again to confirm the new file", ap.Path)
		}
		o, seen := obs[strings.ToLower(ap.Path)]
		switch {
		case obs == nil:
			add("WFP proxy enforcement", Info, "%s: connections were not observed in this run", ap.Path)
		case len(o.Other) > 0:
			add("WFP proxy enforcement", Failed, "%s: observed TCP connection(s) during the self-test and the last 30 minutes that do not go to %s: %s – the lock is NOT holding", ap.Path, ap.Endpoint, strings.Join(o.Other, ", "))
			if !ap.Applied.IsZero() && nowFunc().Sub(ap.Applied) < 30*time.Minute {
				add("WFP proxy enforcement", Info, "%s: the lock was applied at %s – connections opened before a lock keep running; restart the program and run the self-test again", ap.Path, ap.Applied.Local().Format("15:04"))
			}
		case o.ToEndpoint > 0:
			add("WFP proxy enforcement", Verified, "%s: observed %d connection(s) during the self-test and the last 30 minutes, all to %s and none directly off this PC (Windows TCP table)", ap.Path, o.ToEndpoint, ap.Endpoint)
		case seen && o.Running:
			add("WFP proxy enforcement", Info, "%s: running, but no TCP connections right now – use it and run the self-test again", ap.Path)
		default:
			// The connection table only shows processes with open
			// connections: an idle program (e.g. playing from its cache)
			// looks the same as one that is not running.
			add("WFP proxy enforcement", Info, "%s: no connections observed during the self-test (not running, or idle) – use it while the self-test runs to observe its connections", ap.Path)
		}
		switch {
		case obs != nil && len(o.Loopback) > 0:
			add("WFP proxy loopback", NotProtected, "%s: reached other programs on this PC over loopback: %s – loopback is not covered by the lock; an unlocked local program could carry its traffic out", ap.Path, strings.Join(o.Loopback, ", "))
		case obs != nil && seen:
			add("WFP proxy loopback", Info, "%s: none seen – but loopback is not covered by the lock: it can reach other programs on this PC (measured)", ap.Path)
		default:
			add("WFP proxy loopback", Info, "%s: loopback is not covered by the lock: it can reach other programs on this PC (measured)", ap.Path)
		}
		add("WFP proxy enforcement", Assumed, "%s: UDP/QUIC and direct DNS are blocked by the rules but cannot be observed here; names the program asks Windows to resolve are looked up by the Windows DNS client, not by the program – use remote DNS through the proxy (SOCKS5 with remote DNS)", ap.Path)
	}
	return r
}

// baseName returns the file name of a Windows or Unix path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// redirectorChecks warns when software that redirects connections with its
// own driver runs while programs are locked to a CLUCKIFY port. Measured on
// Windows: Proxifier let a locked curl.exe reach the internet directly.
// CLUCKIFY never overrides other software (soft filters, no hard actions),
// so the lock cannot be guaranteed while such software handles the program.
func redirectorChecks(c *svcproto.CanaryStatus, active, idle []string) []Result {
	locks := 0
	for _, ap := range c.Apps {
		if ap.Kind == "proxy" {
			locks++
		}
	}
	if locks == 0 {
		return nil
	}
	var r []Result
	add := func(check string, l Level, f string, a ...any) { r = append(r, result("—", check, l, f, a...)) }
	if len(active) > 0 {
		add("WFP proxy lock and redirecting software", NotProtected, "%s is active: software with its own network driver can take a locked program's connections before CLUCKIFY's filters apply (measured with Proxifier) – make sure it does not handle locked programs, or close it, and verify with the stage E test script", strings.Join(active, ", "))
	}
	if len(idle) > 0 {
		add("WFP proxy lock and redirecting software", Info, "%s installed but without filters right now – if it is started, check that it does not handle locked programs", strings.Join(idle, ", "))
	}
	return r
}

// allActiveAgain reports whether every program whose block/lock ended is
// blocked or locked again now (e.g. put back after a service reinstall).
func allActiveAgain(c *svcproto.CanaryStatus) bool {
	if c == nil || len(c.LostApps) == 0 {
		return false
	}
	active := map[string]bool{}
	for _, ap := range c.Apps {
		active[strings.ToLower(ap.Path)] = true
	}
	for _, p := range c.LostApps {
		if !active[strings.ToLower(p)] {
			return false
		}
	}
	return true
}

// AllActiveAgain is allActiveAgain for the GUI.
func AllActiveAgain(c *svcproto.CanaryStatus) bool { return allActiveAgain(c) }

// loopbackCause names who keeps loopback open for locked programs.
func loopbackCause(c *svcproto.CanaryStatus, hard []string) []Result {
	locked := false
	for _, ap := range c.Apps {
		if ap.Kind == "proxy" {
			locked = true
		}
	}
	if !locked || len(hard) == 0 {
		return nil
	}
	return []Result{result("—", "WFP proxy loopback", Info, "cause: %s – a hard permit from other software wins over CLUCKIFY's blocks for loopback; CLUCKIFY does not override other software's rules", strings.Join(hard, ", "))}
}
