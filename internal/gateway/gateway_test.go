package gateway

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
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

func origin(t *testing.T) int {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	p, _ := strconv.Atoi(u.Port())
	return p
}

// socksRep performs a SOCKS5 CONNECT to localhost:port and returns the reply code.
func socksRep(t *testing.T, proxyAddr string, port int) byte {
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", proxyAddr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	host := "localhost"
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	return rep[1]
}

func twoEndpointConfig(t *testing.T) *config.Config {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	c.Active().Rules = []rules.Rule{{ID: "b", Enabled: true, Action: rules.Block, Host: "localhost"}}
	e := c.AddEndpoint("Open")
	e.Listen = freePort(t)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEndpointsAreIndependent(t *testing.T) {
	port := origin(t)
	c := twoEndpointConfig(t)
	g := New(monitor.New(100), nil)
	g.Apply(c, true)
	defer g.StopAll()

	if got := socksRep(t, c.Endpoints[0].Listen, port); got != 0x02 {
		t.Fatalf("endpoint 1 (blocking profile) should refuse, rep=%d", got)
	}
	if got := socksRep(t, c.Endpoints[1].Listen, port); got != 0 {
		t.Fatalf("endpoint 2 (open profile) should allow, rep=%d", got)
	}
	time.Sleep(50 * time.Millisecond)
	st := g.Statuses()
	if st[0].Stats.Blocked != 1 || st[0].Stats.Allowed != 0 || st[1].Stats.Blocked != 0 || st[1].Stats.Allowed != 1 {
		t.Fatalf("per-endpoint stats wrong: %+v / %+v", st[0].Stats, st[1].Stats)
	}
	l := g.Mon.List()
	for _, s := range l {
		if s.EndpointID == "" || s.Profile == "" {
			t.Fatalf("connection without endpoint/profile: %+v", s)
		}
	}
}

func TestFailedEndpointDoesNotAffectOthers(t *testing.T) {
	port := origin(t)
	c := twoEndpointConfig(t)
	// Occupy endpoint 1's port so it cannot start.
	blocker, err := net.Listen("tcp", c.Endpoints[0].Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	g := New(monitor.New(100), nil)
	g.Apply(c, true)
	defer g.StopAll()
	st := g.Statuses()
	if st[0].Running || st[0].Err == "" {
		t.Fatalf("endpoint 1 should report an error: %+v", st[0])
	}
	if !st[1].Running {
		t.Fatalf("endpoint 2 must still run: %+v", st[1])
	}
	if got := socksRep(t, c.Endpoints[1].Listen, port); got != 0 {
		t.Fatalf("endpoint 2 broken, rep=%d", got)
	}
}

func TestDenyDirectNeverFallsBack(t *testing.T) {
	port := origin(t)
	c := twoEndpointConfig(t)
	vpn := c.Profile(c.Endpoints[1].Profile)
	vpn.DenyDirect = true
	vpn.Upstream = config.Upstream{Type: "socks5", Address: "127.0.0.1:1"} // dead upstream
	g := New(monitor.New(100), nil)
	g.Apply(c, true)
	defer g.StopAll()
	if got := socksRep(t, c.Endpoints[1].Listen, port); got == 0 {
		t.Fatal("dead upstream must fail closed, not go direct")
	}
	// Without upstream: refused as policy.
	vpn.Upstream = config.Upstream{}
	g.Apply(c, true)
	if got := socksRep(t, c.Endpoints[1].Listen, port); got != 0x02 {
		t.Fatalf("direct must be refused, rep=%d", got)
	}
	if r := g.Statuses()[1].Route; r != "blocked (direct not allowed)" {
		t.Fatalf("route %q", r)
	}
}

func TestReconcileAddDisableRemove(t *testing.T) {
	c := twoEndpointConfig(t)
	g := New(monitor.New(100), nil)
	g.Apply(c, true)
	defer g.StopAll()
	if g.RunningCount() != 2 {
		t.Fatal("expected 2 running")
	}
	// Disable endpoint 2.
	c.Endpoints[1].Enabled = false
	g.Apply(c, true)
	if g.RunningCount() != 1 {
		t.Fatal("disable failed")
	}
	if conn, err := net.DialTimeout("tcp", c.Endpoints[1].Listen, time.Second); err == nil {
		conn.Close()
		t.Fatal("disabled endpoint still listening")
	}
	// Move endpoint 1 to a new port.
	old := c.Endpoints[0].Listen
	c.Endpoints[0].Listen = freePort(t)
	g.Apply(c, true)
	if conn, err := net.DialTimeout("tcp", old, time.Second); err == nil {
		conn.Close()
		t.Fatal("old port still listening")
	}
	if g.Statuses()[0].Listen != c.Endpoints[0].Listen || !g.Statuses()[0].Running {
		t.Fatal("restart on new port failed")
	}
	// Remove endpoint 1.
	c.DeleteEndpoint(c.Endpoints[0].ID)
	g.Apply(c, true)
	if len(g.Statuses()) != 1 || g.RunningCount() != 0 {
		t.Fatalf("remove failed: %+v", g.Statuses())
	}
	g.StopAll()
	if g.RunningCount() != 0 {
		t.Fatal("stop all")
	}
	_ = fmt.Sprint
}

func TestDNSStatusAndInvalidDNSFailsClosed(t *testing.T) {
	c := twoEndpointConfig(t)
	c.Profile(c.Endpoints[0].Profile).DNS = config.DNSConfig{Mode: "doh", Preset: "quad9"}
	g := New(monitor.New(10), nil)
	g.Apply(c, true)
	defer g.StopAll()
	st := g.Statuses()
	if st[0].DNS != "DoH Quad9 Secure" || !st[0].EncryptedDNS {
		t.Fatalf("dns status %+v", st[0])
	}
	if st[1].EncryptedDNS {
		t.Fatal("system DNS must not be reported as encrypted")
	}
	// Fallback allowed → not reported as encrypted.
	c.Profile(c.Endpoints[0].Profile).DNS.AllowFallback = true
	g.Apply(c, true)
	if g.Statuses()[0].EncryptedDNS {
		t.Fatal("DoH with plaintext fallback reported as encrypted")
	}
	// Broken DNS settings: the endpoint must stop instead of using plaintext DNS.
	c.Profile(c.Endpoints[0].Profile).DNS = config.DNSConfig{Mode: "doh", URL: "http://insecure.example/dns-query"}
	g.Apply(c, true)
	st = g.Statuses()
	if st[0].Running || st[0].Err == "" || !st[1].Running {
		t.Fatalf("invalid DNS must stop only that endpoint: %+v / %+v", st[0], st[1])
	}
}

type listSource map[string]*filter.Set

func (l listSource) Get(id string) *filter.Set { return l[id] }

func TestBlocklistPerProfileAndMissingLists(t *testing.T) {
	port := origin(t)
	c := twoEndpointConfig(t)
	c.Profile(c.Endpoints[0].Profile).Rules = nil // endpoint 1 no longer blocks by rule
	c.AddList("ads", config.BlockList{Name: "Test ads", Enabled: true})
	c.AddList("missing", config.BlockList{Name: "Not downloaded", Enabled: true})
	p2 := c.Profile(c.Endpoints[1].Profile)
	p2.Lists = []string{"ads", "missing"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	set, _, err := filter.Parse(strings.NewReader("example-block.test\n"))
	if err != nil {
		t.Fatal(err)
	}

	g := New(monitor.New(100), nil)
	g.Lists = listSource{"ads": set}
	g.Apply(c, true)
	defer g.StopAll()

	// A selected list that cannot be loaded keeps endpoint 2 closed (fail closed),
	// while endpoint 1 (other profile) keeps running.
	st := g.Statuses()
	if st[1].Running || !strings.Contains(st[1].Err, "Not downloaded") || !st[0].Running {
		t.Fatalf("missing list must close only endpoint 2: %+v / %+v", st[0], st[1])
	}
	// Deselecting the missing list opens it again, with the loaded list enforced.
	p2.Lists = []string{"ads"}
	g.Apply(c, true)
	st = g.Statuses()
	if !st[1].Running || st[1].ListsActive != 1 || st[1].ListsMissing != 0 || st[0].ListsActive != 0 {
		t.Fatalf("list status: %+v / %+v", st[0], st[1])
	}
	// Endpoint 2 (uses the list) refuses the listed domain without dialling;
	// endpoint 1 (no list) tries to connect (and fails only because the
	// test domain does not resolve).
	if rep := socksRepHost(t, c.Endpoints[1].Listen, "x.example-block.test", port); rep != 0x02 {
		t.Fatalf("listed domain not blocked on endpoint 2, rep=%d", rep)
	}
	if rep := socksRepHost(t, c.Endpoints[0].Listen, "x.example-block.test", port); rep == 0x02 {
		t.Fatal("list leaked into endpoint 1's profile")
	}
	// Disabling the list stops enforcement.
	c.List("ads").Enabled = false
	g.Apply(c, true)
	if g.Statuses()[1].ListsActive != 0 {
		t.Fatal("disabled list still active")
	}
}

func socksRepHost(t *testing.T, proxyAddr, host string, port int) byte {
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	return rep[1]
}

func TestSessionRulesAndLearning(t *testing.T) {
	c := config.Default()
	c.Endpoints[0].Listen = freePort(t)
	tpl, _ := config.TemplateFor(config.TemplateLockdown)
	p := c.Active()
	p.Guard, p.DefaultPolicy, p.Learning = tpl.Guard, tpl.Policy, tpl.Learning
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	g := New(monitor.New(10), nil)
	g.Apply(c, false)
	e := g.Engine(p.Name)
	req := rules.Request{Host: "new.example", Port: 443}
	if d := e.Evaluate(req); d.Action != rules.Block || d.RuleID != "" {
		t.Fatalf("lockdown default: %+v", d)
	}
	if err := g.AddSessionRule(p.Name, rules.Rule{Action: rules.Allow, Host: "new.example", Ports: "443"}); err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate(req); d.Action != rules.Allow {
		t.Fatalf("session rule not used: %+v", d)
	}
	// Session rules survive a config re-apply but are not saved in the config.
	g.Apply(c, false)
	if d := g.Engine(p.Name).Evaluate(req); d.Action != rules.Allow || len(c.Active().Rules) != 0 {
		t.Fatal("session rule lost on apply or leaked into config")
	}
	g.ClearSessionRules("")
	if d := g.Engine(p.Name).Evaluate(req); d.Action != rules.Block {
		t.Fatal("clear failed")
	}
}
