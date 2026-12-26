package audit

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	l.Close()
	return a
}

type lists map[string]*filter.Set

func (l lists) Get(id string) *filter.Set { return l[id] }

func find(rs []Result, endpointPrefix, check string) *Result {
	for i := range rs {
		if strings.HasPrefix(rs[i].Endpoint, endpointPrefix) && rs[i].Key == check {
			return &rs[i]
		}
	}
	return nil
}

func TestAuditDistinguishesVerifiedAssumedNotProtected(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	c.Endpoints[0].Name = "Open"
	vpn := c.AddEndpoint("VPN")
	vpn.Listen = freePort(t)
	p := c.Profile(vpn.Profile)
	p.DenyDirect = true
	p.KillSwitch = config.KillSwitch{Enabled: true, Adapter: "definitely-not-an-adapter"}
	up := c.AddEndpoint("Upstream")
	up.Listen = freePort(t)
	c.Profile(up.Profile).Upstream = config.Upstream{Type: "socks5", Address: c.Endpoints[0].Listen}
	c.AddList("ads", config.BlockList{Name: "Ads", Enabled: true})
	c.AddList("gone", config.BlockList{Name: "Gone", Enabled: true})
	c.Profile("Default").Lists = []string{"ads"}
	// An endpoint whose profile needs a list that cannot be loaded stays closed.
	broken := c.AddEndpoint("Broken")
	broken.Listen = freePort(t)
	c.Profile(broken.Profile).Lists = []string{"gone"}
	off := c.AddEndpoint("Off")
	off.Listen = freePort(t)
	off.Enabled = false
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	set, _, _ := filter.Parse(strings.NewReader("ads.test\n"))
	g := gateway.New(monitor.New(100), nil)
	g.Lists = lists{"ads": set}
	g.Apply(c, true)
	defer g.StopAll()

	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1})
	for _, r := range rs {
		t.Logf("%-28s %-28s %-14s %s", r.Endpoint, r.Check, r.Level, r.Detail)
	}
	expect := []struct {
		ep, check string
		level     Level
	}{
		{"Open", "exposure", Verified},
		{"Open", "SOCKS5", Verified},
		{"Open", "HTTP", Verified},
		{"Open", "relay", Verified},
		{"Open", "kill switch", NotProtected},
		{"Open", "DNS", NotProtected},
		{"Open", "blocklist", Verified},
		{"VPN", "direct internet", Verified},
		{"VPN", "kill switch", Verified}, // tripped: adapter missing → blocking
		{"VPN", "kill switch (simulated drop)", Simulated},
		{"Upstream", "upstream", Verified},
		{"Upstream", "fail-closed (upstream)", Simulated},
		{"Upstream", "DNS", Assumed},
		{"Off", "status", Info},
		{"—", "proxy loop", Verified},
		{"—", "TLS", Verified},
	}
	for _, e := range expect {
		r := find(rs, e.ep, e.check)
		if r == nil {
			t.Errorf("missing check %s/%s", e.ep, e.check)
			continue
		}
		if r.Level != e.level {
			t.Errorf("%s/%s = %s (%s), want %s", e.ep, e.check, r.Level, r.Detail, e.level)
		}
	}
	// The endpoint with an unloadable list is closed and says why.
	if r := find(rs, "Broken", "status"); r == nil || r.Level != Failed || !strings.Contains(r.Detail, "Gone") {
		t.Errorf("broken endpoint: %+v", r)
	}
	// Audit must not change running state.
	if g.RunningCount() != 3 {
		t.Fatalf("audit changed running endpoints: %d", g.RunningCount())
	}
}

func TestAuditReportsDeadUpstreamAndNotRunning(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	c.Active().Upstream = config.Upstream{Type: "http", Address: freePort(t)} // nothing listening
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: 2})
	if r := find(rs, "Default", "upstream"); r == nil || r.Level != Failed {
		t.Fatalf("dead upstream: %+v", r)
	}
	if r := find(rs, "—", "apps outside the proxy"); r == nil || r.Level != NotProtected {
		t.Fatalf("bypass: %+v", r)
	}
	g.StopAll()
	rs = Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1})
	if r := find(rs, "Default", "status"); r == nil || r.Level != Failed {
		t.Fatalf("not running: %+v", r)
	}
}

func TestAuditEncryptedDNSFailClosed(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	c.Active().DNS = config.DNSConfig{Mode: "doh", Preset: "quad9"}
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1}) // no DNS query sent
	if r := find(rs, "Default", "DNS"); r == nil || r.Level != Assumed {
		t.Fatalf("DNS without test query must be 'assumed': %+v", r)
	}
	if r := find(rs, "Default", "fail-closed (DNS)"); r == nil || r.Level != Simulated {
		t.Fatalf("DNS fail-closed: %+v", r)
	}
	c.Active().DNS.AllowFallback = true
	g.Apply(c, true)
	rs = Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1})
	if r := find(rs, "Default", "DNS"); r == nil || r.Level != NotProtected {
		t.Fatalf("fallback must be 'not protected': %+v", r)
	}
}

// forwarder imitates a tool like Proxifier sitting between CLUCKIFY's own
// test connection and the endpoint (it opens a new connection per client).
func forwarder(t *testing.T, to string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				u, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer u.Close()
				go io.Copy(u, c)
				io.Copy(c, u)
			}()
		}
	}()
	return l.Addr().String()
}

func TestAuditDetectsInterception(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	snaps := g.Snapshots()
	snaps[0].Addr = forwarder(t, snaps[0].Addr)
	rs := Run(context.Background(), snaps, g.Mon, Options{Bypass: -1})
	if r := find(rs, "Default", "interception"); r == nil || r.Level != Failed {
		t.Fatalf("interception not detected: %+v", r)
	}
	for _, chk := range []string{"SOCKS5", "HTTP", "relay"} {
		if r := find(rs, "Default", chk); r == nil || r.Level != Info {
			t.Fatalf("%s must be inconclusive when intercepted: %+v", chk, r)
		}
	}
	// Without the forwarder everything is direct.
	rs = Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1})
	if r := find(rs, "Default", "interception"); r == nil || r.Level != Verified {
		t.Fatalf("direct run: %+v", r)
	}
}

func TestAuditGuardStrict(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	g0, _ := config.TemplateGuard(config.TemplateStrict)
	c.Active().Guard = g0
	// An allow rule must not be able to widen the guard.
	c.Active().Rules = append(c.Active().Rules, rules.Rule{ID: "r1", Enabled: true, Action: rules.Allow, Host: "*"})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1})
	for _, chk := range []string{"port allowlist", "local network", "local network (DNS rebinding)"} {
		if r := find(rs, "Default", chk); r == nil || r.Level != Simulated {
			t.Errorf("%s: %+v", chk, r)
		}
	}
	if r := find(rs, "Default", "relay"); r == nil || r.Level != Info {
		t.Errorf("relay with guard must be info: %+v", r)
	}
	// Each simulation must be refused for its own reason, so a guard must not
	// make other simulations pass.
	if r := find(rs, "Default", "program protection"); r != nil {
		t.Errorf("guard active but reported: %+v", r)
	}
}

func TestVerdictRequiresReason(t *testing.T) {
	var got []Result
	add := func(c string, l Level, f string, a ...any) { got = append(got, Result{Check: c, Level: l}) }
	verdict(add, "x", simResult{refused: true, reason: "kill switch"}, "DNS", "ok", "bad")
	verdict(add, "y", simResult{refused: true, reason: "DNS resolution failed"}, "DNS", "ok", "bad")
	verdict(add, "z", simResult{refused: false}, "DNS", "ok", "bad")
	if got[0].Level != Info || got[1].Level != Simulated || got[2].Level != Failed {
		t.Fatalf("%+v", got)
	}
}

func TestAuditHardDenyAndBan(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1, HardDeny: 0})
	if r := find(rs, "—", "HARD DENY priority"); r == nil || r.Level != Simulated {
		t.Fatalf("priority: %+v", r)
	}
	if r := find(rs, "—", "CLUCKBAN"); r == nil || r.Level != NotProtected {
		t.Fatalf("ban off: %+v", r)
	}
	rs = Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1, HardDeny: -1,
		Ban: gateway.BanSettings(config.Ban{Enabled: true, Threshold: 4})})
	if find(rs, "—", "HARD DENY priority") != nil {
		t.Fatal("HARD DENY reported although not requested")
	}
	for _, chk := range []string{"CLUCKBAN quarantine", "CLUCKBAN release", "CLUCKBAN and blocklists", "CLUCKBAN and browsers"} {
		if r := find(rs, "—", chk); r == nil || r.Level != Simulated {
			t.Errorf("%s: %+v", chk, r)
		}
	}
	// The audit must not quarantine anything real.
	if len(g.Ban.List()) != 0 {
		t.Fatal("audit touched the live quarantine")
	}
}

// A target that accepts and closes at once (data lost) must count as
// "allowed", never as "refused" – otherwise a refusal check could pass
// although CLUCKIFY let the connection through.
func TestSimulationDataLossIsNotRefusal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	r := simulate(proxy.Settings{}, nil, l.Addr().String(), 2*time.Second)
	if r.err != nil || r.refused || !r.lost {
		t.Fatalf("%+v", r)
	}
	var got []Result
	add := func(c string, lv Level, f string, a ...any) { got = append(got, Result{Check: c, Level: lv}) }
	verdict(add, "x", r, "", "ok", "bad")
	if got[0].Level != Failed {
		t.Fatalf("data loss reported as %s", got[0].Level)
	}
}

func TestAuditLearning(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	c.Active().Learning = true
	g := gateway.New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	rs := Run(context.Background(), g.Snapshots(), g.Mon, Options{Bypass: -1, HardDeny: -1})
	if r := find(rs, "Default", "LEARNING"); r == nil || r.Level != Simulated {
		t.Fatalf("%+v", r)
	}
	if len(g.Learn.List()) != 0 {
		t.Fatal("audit wrote into the live learning list")
	}
}

func TestServiceChecks(t *testing.T) {
	if serviceChecks(nil) != nil {
		t.Fatal("nil")
	}
	r := serviceChecks(&ServiceInfo{})
	if len(r) != 1 || r[0].Level != Info {
		t.Fatalf("%+v", r)
	}
	r = serviceChecks(&ServiceInfo{Installed: true, Running: true, Err: "imposter"})
	if r[0].Level != Failed {
		t.Fatalf("%+v", r)
	}
	r = serviceChecks(&ServiceInfo{Installed: true, Running: true, Stage: "A", ProtonVPN: true})
	if len(r) != 3 || r[0].Level != Verified || r[1].Level != Verified {
		t.Fatalf("%+v", r)
	}
	r = serviceChecks(&ServiceInfo{Installed: true, Running: true, CluckifyObjects: 2})
	if r[1].Level != Failed {
		t.Fatalf("%+v", r)
	}
}

func TestCanaryAuditLevels(t *testing.T) {
	lvl := func(rs []Result, check string) []Level {
		var out []Level
		for _, r := range rs {
			if r.Key == check || r.Check == check {
				out = append(out, r.Level)
			}
		}
		return out
	}
	ok := &svcproto.CanaryStatus{Mode: "strict", Expected: 4, Present: 4, ScopeChecked: true}
	rs := canaryChecks(ok, 6)
	if l := lvl(rs, "WFP canary"); len(l) != 1 || l[0] != Verified {
		t.Fatalf("strict ok: %v", rs)
	}
	if l := lvl(rs, "WFP scope"); len(l) != 1 || l[0] != Verified {
		t.Fatalf("scope ok: %v", rs)
	}
	bad := &svcproto.CanaryStatus{Mode: "strict", Expected: 4, Present: 3, Missing: []string{"x"}, ScopeChecked: true,
		Scope: []string{"filter y: 0 conditions"}, Lost: "Safe lost", PathExists: true}
	rs = canaryChecks(bad, 4)
	for _, c := range []string{"WFP scope", "WFP canary"} {
		for _, l := range lvl(rs, c) {
			if l != Failed {
				t.Fatalf("%s: %v", c, rs)
			}
		}
	}
	if l := lvl(rs, "WFP recovery"); len(l) != 1 || l[0] != NotProtected {
		t.Fatalf("lost: %v", rs)
	}
	dis := &svcproto.CanaryStatus{Mode: "strict", Expected: 4, Present: 4, Disabled: 4, ScopeChecked: true}
	if l := lvl(canaryChecks(dis, 6), "WFP canary"); l[0] != NotProtected {
		t.Fatal("disabled filters must not be verified")
	}
	// Objects without a journal entry: never pass silently.
	if l := lvl(canaryChecks(&svcproto.CanaryStatus{ScopeChecked: true}, 3), "WFP canary"); l[0] != Failed {
		t.Fatal("orphan objects")
	}
}

func TestProgramBlockAuditIsHonest(t *testing.T) {
	c := &svcproto.CanaryStatus{ScopeChecked: true, Apps: []svcproto.AppStatus{{Path: `C:\Windows\System32\curl.exe`, Expected: 4, Present: 4}}}
	rs := canaryChecks(c, 7)
	var levels []Level
	for _, r := range rs {
		if r.Key == "WFP program block" {
			levels = append(levels, r.Level)
		}
	}
	// Rule presence is verified; real blocking is only assumed (not tested).
	if len(levels) != 2 || levels[0] != Verified || levels[1] != Assumed {
		t.Fatalf("%v", rs)
	}
	c.Apps[0].Present = 2
	for _, r := range canaryChecks(c, 5) {
		if r.Key == "WFP program block" && r.Level != Failed {
			t.Fatal("missing filters not failed")
		}
	}
}

func TestStrictBlockAndIntegrityAudit(t *testing.T) {
	c := &svcproto.CanaryStatus{ScopeChecked: true, AppMode: "strict",
		Apps: []svcproto.AppStatus{{Path: `C:\Windows\System32\curl.exe`, Expected: 6, Present: 6}}}
	var detail string
	for _, r := range canaryChecks(c, 8) {
		if r.Key == "WFP program block" && r.Level == Verified {
			detail = r.Detail
		}
		if r.Key == "WFP integrity" {
			t.Fatal("integrity item without an event")
		}
	}
	if !strings.Contains(detail, "Strict Lockdown") {
		t.Fatalf("strict block not described as such: %q", detail)
	}
	c.Tamper, c.TamperAt = "Strict Lockdown (curl.exe): 6 of 6 filters missing – repaired at …", time.Now()
	found := false
	for _, r := range canaryChecks(c, 8) {
		if r.Key == "WFP integrity" {
			found = true
			if r.Level != NotProtected {
				t.Fatalf("repaired tamper level %v", r.Level)
			}
		}
	}
	if !found {
		t.Fatal("unacknowledged integrity event not audited")
	}
	c.Tamper = "Strict Lockdown (curl.exe): 6 of 6 filters missing – repair FAILED: …"
	for _, r := range canaryChecks(c, 8) {
		if r.Key == "WFP integrity" && r.Level != Failed {
			t.Fatalf("failed repair level %v", r.Level)
		}
	}
}

func TestLockAuditJudgesObservedTraffic(t *testing.T) {
	ff := `C:\Program Files\Mozilla Firefox\firefox.exe`
	c := &svcproto.CanaryStatus{ScopeChecked: true, Apps: []svcproto.AppStatus{{Path: ff, Kind: "proxy", Endpoint: "127.0.0.1:3686", Expected: 5, Present: 5}}}
	level := func(obs map[string]Observation) (rules, enf Level) {
		for _, r := range lockChecks(c, obs) {
			switch {
			case r.Key == "WFP proxy lock":
				rules = r.Level
			case r.Key == "WFP proxy enforcement" && r.Level != Assumed:
				enf = r.Level
			}
		}
		return
	}
	key := strings.ToLower(ff)
	if r, e := level(map[string]Observation{key: {Running: true, ToEndpoint: 3}}); r != Verified || e != Verified {
		t.Fatalf("clean: %v %v", r, e)
	}
	// Rules present but a direct connection observed: enforcement FAILED.
	if _, e := level(map[string]Observation{key: {Running: true, ToEndpoint: 3, Other: []string{"93.184.215.14:443"}}}); e != Failed {
		t.Fatalf("bypass: %v", e)
	}
	// Nothing observed is never "verified".
	if _, e := level(map[string]Observation{}); e == Verified {
		t.Fatal("not running reported as verified")
	}
	if _, e := level(nil); e == Verified {
		t.Fatal("no observation reported as verified")
	}
	// UDP/DNS always stays assumed.
	assumed := false
	for _, r := range lockChecks(c, nil) {
		if r.Key == "WFP proxy enforcement" && r.Level == Assumed && strings.Contains(r.Detail, "DNS") {
			assumed = true
		}
	}
	if !assumed {
		t.Fatal("UDP/DNS not reported as assumed")
	}
	// Loopback to another program: internet stays verified, loopback is NOT PROTECTED.
	var loop Level
	for _, r := range lockChecks(c, map[string]Observation{key: {Running: true, ToEndpoint: 3, Loopback: []string{"127.0.0.1:8000 → powershell.exe"}}}) {
		if r.Key == "WFP proxy enforcement" && r.Level != Assumed && r.Level != Verified {
			t.Fatalf("loopback must not change the internet verdict: %v", r.Level)
		}
		if r.Key == "WFP proxy loopback" {
			loop = r.Level
		}
	}
	if loop != NotProtected {
		t.Fatalf("loopback level %v", loop)
	}
	// No loopback seen still says loopback is not covered – never a pass.
	for _, r := range lockChecks(c, map[string]Observation{key: {Running: true, ToEndpoint: 3}}) {
		if r.Key == "WFP proxy loopback" && (r.Level != Info || !strings.Contains(r.Detail, "not covered")) {
			t.Fatalf("loopback without observation: %v %s", r.Level, r.Detail)
		}
	}
	// A fresh lock with a bypass: still FAILED, plus a restart hint.
	old := nowFunc
	defer func() { nowFunc = old }()
	applied := time.Date(2026, 12, 26, 14, 25, 0, 0, time.Local)
	nowFunc = func() time.Time { return applied.Add(10 * time.Minute) }
	c.Apps[0].Applied = applied
	hint := false
	for _, r := range lockChecks(c, map[string]Observation{key: {Running: true, Other: []string{"93.184.215.14:443"}}}) {
		if r.Key == "WFP proxy enforcement" && r.Level == Info && strings.Contains(r.Detail, "restart the program") {
			hint = true
		}
	}
	if !hint {
		t.Fatal("no restart hint for a fresh lock")
	}
	c.Apps[0].Applied = time.Time{}

	// Proxy locks are not reported as program blocks.
	for _, r := range canaryChecks(c, 7) {
		if r.Key == "WFP program block" {
			t.Fatal("lock reported as a block")
		}
	}
}

func TestProgramRulesAreNotUnexplainedObjects(t *testing.T) {
	c := &svcproto.CanaryStatus{ScopeChecked: true, Apps: []svcproto.AppStatus{{Path: `C:\x\MANTRA.exe`, Kind: "proxy", Endpoint: "127.0.0.1:3687", Expected: 5, Present: 5}}}
	for _, r := range canaryChecks(c, 7) {
		if r.Key == "WFP canary" && r.Level == Failed {
			t.Fatalf("lock reported as unexplained objects: %s", r.Detail)
		}
	}
	// Objects with nothing recorded are still a failure.
	failed := false
	for _, r := range canaryChecks(&svcproto.CanaryStatus{ScopeChecked: true}, 7) {
		failed = failed || (r.Key == "WFP canary" && r.Level == Failed)
	}
	if !failed {
		t.Fatal("unexplained objects not reported")
	}
}

func TestRecoveryLineIsStructured(t *testing.T) {
	c := &svcproto.CanaryStatus{ScopeChecked: true, Lost: "program block(s) removed because …", LostApps: []string{`C:\x\MANTRA.exe`}, LostAt: time.Now()}
	found := false
	for _, r := range canaryChecks(c, 0) {
		if r.Key == "WFP recovery" {
			found = true
			if !strings.Contains(r.Detail, "MANTRA.exe") || strings.Contains(r.Detail, `C:\x`) || strings.Contains(r.Detail, "program block(s) removed") {
				t.Fatalf("detail %q", r.Detail)
			}
		}
	}
	if !found {
		t.Fatal("loss not audited")
	}
}

func TestRedirectorWarningOnlyWithLocks(t *testing.T) {
	lock := &svcproto.CanaryStatus{Apps: []svcproto.AppStatus{{Path: `C:\x\a.exe`, Kind: "proxy", Endpoint: "127.0.0.1:3686"}}}
	if r := redirectorChecks(&svcproto.CanaryStatus{}, []string{"Proxifier Provider"}, nil); r != nil {
		t.Fatal("warning without locks")
	}
	r := redirectorChecks(lock, []string{"Proxifier Provider"}, []string{"Adguard Provider"})
	if len(r) != 2 || r[0].Level != NotProtected || r[1].Level != Info {
		t.Fatalf("%+v", r)
	}
}

func TestLoopbackCause(t *testing.T) {
	c := &svcproto.CanaryStatus{Apps: []svcproto.AppStatus{{Path: `C:\ff\firefox.exe`, Kind: "proxy", Endpoint: "127.0.0.1:3687"}}}
	r := loopbackCause(c, []string{"ProtonVPN permit IPv4 loopback (ProtonVPN Dynamic Provider)"})
	if len(r) != 1 || r[0].Level != Info || !strings.Contains(r[0].Detail, "ProtonVPN permit IPv4 loopback") {
		t.Fatalf("%+v", r)
	}
	if loopbackCause(c, nil) != nil {
		t.Fatal("no cause without hard permits")
	}
	if loopbackCause(&svcproto.CanaryStatus{Apps: []svcproto.AppStatus{{Path: "x"}}}, []string{"a"}) != nil {
		t.Fatal("blocks only: no loopback row")
	}
}
