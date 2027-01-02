// Package gateway runs one independent CLUCKPROXY instance per configured
// endpoint and keeps them in sync with the configuration.
//
// Isolation guarantees:
//   - every endpoint has its own proxy.Server, listener, kill-switch watcher
//     and settings; a failing endpoint (e.g. port in use) is reported on that
//     endpoint only and never stops or alters the others;
//   - a connection is always handled with the settings of the endpoint it
//     arrived on. There is no code path that hands a connection to another
//     endpoint or profile, so there is no cross-profile fallback.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/dns"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/learn"
	"github.com/caffinatedchicken/Cluckify/internal/mirror"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// Status describes one endpoint for display.
type Status struct {
	ID, Name, Listen, Profile string
	Enabled                   bool
	Running                   bool
	Err                       string // last start error, if any
	KillSwitch                bool
	Tripped                   bool
	KSAdapter                 string
	Route                     string // "direct", "HTTP → host:port", …
	DNS                       string // how host names are resolved
	EncryptedDNS              bool   // DoH without plaintext fallback, or remote DNS via upstream
	DenyDirect                bool
	DefaultDeny               bool
	ListsActive               int    // blocklists enforced for this endpoint's profile
	ListsMissing              int    // selected but not downloaded – not enforced
	GuardPorts                string // allowed destination ports ("" = any)
	GuardLAN                  bool   // local network blocked
	Stats                     monitor.Stats
}

type instance struct {
	ep       config.Endpoint
	srv      *proxy.Server
	err      error
	listen   string // address the server was started with
	reported string // last error announced (avoids repeating the same event)

	resolver dns.Resolver // this endpoint's own CLUCKDNS instance (own cache)
	dnsKey   string       // settings the resolver was built from
}

// Gateway owns all endpoint instances. Safe for concurrent use.
type Gateway struct {
	// ProgramBlocked is passed to every endpoint (see proxy.Server).
	ProgramBlocked func(pid int) (path string, blocked bool)
	// ProgramBinding is passed to every endpoint (see proxy.Server).
	ProgramBinding func(pid int) (path, endpoint string)
	Mon            *monitor.Monitor
	Lookup         proxy.ProcessLookup
	Adapter        proxy.AdapterCheck // optional override (tests)

	// Lists provides blocklist data (CLUCKFILTER); may be nil.
	Lists ListSource

	mu       sync.Mutex
	listInfo map[string][2]int // profile → {active lists, enabled-but-missing lists}
	inst     map[string]*instance
	order    []string
	engines  map[string]*rules.Engine // one engine per profile (shared hit counters)
	wanted   bool                     // whether endpoints should be running

	hard   *rules.Engine // HARD DENY tier shared by all endpoints
	mirror mirror.Holder // CLUCKMIRROR shared by all endpoints
	// listFail: per profile, selected blocklists that could not be loaded.
	listFail map[string][]string
	// Learn records connections for LEARNING-mode profiles.
	Learn *learn.Recorder
	// session rules live in memory only (approved "for this session").
	session map[string][]rules.Rule
	base    map[string]baseRules
	// Ban is CLUCKBAN, shared by all endpoints (one app = one quarantine).
	Ban *ban.Manager
}

// ListSource returns the loaded set for a list id (nil if not downloaded).
type ListSource interface {
	Get(id string) *filter.Set
}

// New creates an empty gateway.
func New(mon *monitor.Monitor, lookup proxy.ProcessLookup) *Gateway {
	g := &Gateway{Mon: mon, Lookup: lookup, inst: map[string]*instance{}, engines: map[string]*rules.Engine{},
		hard: rules.NewEngine(rules.Allow, nil), Ban: ban.New(), Learn: learn.New(),
		session: map[string][]rules.Rule{}, base: map[string]baseRules{}}
	g.Learn.OnNew = func(it learn.Item) {
		if mon != nil {
			mon.Event(monitor.EventLearn, fmt.Sprintf("%s → %s:%d", orUnknown(it.App), it.Host, it.Port))
		}
	}
	g.Ban.OnQuarantine = func(e ban.Entry) {
		if mon != nil {
			k := monitor.EventBan
			if !e.Blocking {
				k = monitor.EventBanWarn
			}
			mon.Event(k, e.App+": "+e.Reason)
		}
	}
	return g
}

type baseRules struct {
	def   rules.Action
	rules []rules.Rule
}

func orUnknown(app string) string {
	if app == "" {
		return "?"
	}
	return app
}

// AddSessionRule adds a rule to a profile that lasts until CLUCKIFY exits.
// It is evaluated after the profile's own rules.
func (g *Gateway) AddSessionRule(profile string, r rules.Rule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	r.ID = "session-" + config.NewID()
	r.Enabled = true
	if r.Note == "" {
		r.Note = "session (until CLUCKIFY exits)"
	}
	g.session[profile] = append(g.session[profile], r)
	g.rebuildLocked(profile)
	return nil
}

// SessionRules returns a profile's session rules.
func (g *Gateway) SessionRules(profile string) []rules.Rule {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]rules.Rule(nil), g.session[profile]...)
}

// ClearSessionRules removes all session rules of a profile ("" = all).
func (g *Gateway) ClearSessionRules(profile string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for p := range g.session {
		if profile == "" || p == profile {
			delete(g.session, p)
			g.rebuildLocked(p)
		}
	}
}

func (g *Gateway) rebuildLocked(profile string) {
	e, b := g.engines[profile], g.base[profile]
	if e == nil {
		return
	}
	e.Set(b.def, append(append([]rules.Rule(nil), b.rules...), g.session[profile]...))
}

// HardDeny returns the shared HARD DENY engine.
func (g *Gateway) HardDeny() *rules.Engine {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hard
}

// MirrorChecker builds the CLUCKMIRROR checker from the configuration
// (nil when the user turned it off).
func MirrorChecker(m config.Mirror) *mirror.Checker {
	if m.Off {
		return nil
	}
	prot := m.Protected
	if len(prot) == 0 {
		prot = mirror.DefaultProtected
	}
	c := mirror.New(prot, m.Allowed)
	c.BlockAll = m.BlockAll
	return c
}

// BanSettings converts the configuration to CLUCKBAN settings.
func BanSettings(b config.Ban) ban.Settings {
	return ban.Settings{Enabled: b.Enabled, Threshold: b.Threshold, Window: time.Duration(b.WindowSec) * time.Second,
		Duration: time.Duration(b.Minutes) * time.Minute, Flood: b.FloodPer10s, Whitelist: b.Whitelist,
		QuarantineShared: b.QuarantineShared}
}

func settingsFor(e config.Endpoint, p *config.Profile) proxy.Settings {
	ports, _ := rules.ParsePortSet(p.Guard.AllowedPorts) // validated with the config
	return proxy.Settings{
		Guard:       proxy.Guard{Ports: ports, PortSpec: p.Guard.AllowedPorts, BlockLAN: p.Guard.BlockLAN},
		Learning:    p.Learning,
		EndpointID:  e.ID,
		Endpoint:    e.Name,
		Profile:     p.Name,
		LogMode:     p.LogMode,
		Upstream:    p.Upstream,
		BindAdapter: p.BindAdapter,
		KillSwitch:  p.KillSwitch,
		DenyDirect:  p.DenyDirect,
	}
}

// Apply reconciles running endpoints with cfg. If run is true, enabled
// endpoints are started (errors are recorded per endpoint); if false, all
// endpoints are stopped. Settings and rules are always updated in place.
func (g *Gateway) Apply(cfg *config.Config, run bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wanted = run

	// HARD DENY and CLUCKBAN are global: the same for every endpoint.
	var hd []rules.Rule
	for _, r := range cfg.HardDeny {
		if r.Enabled && r.Action == rules.Block {
			hd = append(hd, r)
		}
	}
	g.hard.Set(rules.Allow, hd)
	g.Ban.Configure(BanSettings(cfg.Ban))
	g.mirror.Set(MirrorChecker(cfg.Mirror))

	// Rule engines per profile: reuse to keep hit counters.
	seen := map[string]bool{}
	g.listInfo = map[string][2]int{}
	g.listFail = map[string][]string{}
	for _, p := range cfg.Profiles {
		seen[p.Name] = true
		pr := rules.PruneExpired(p.Rules, timeNow())
		g.base[p.Name] = baseRules{p.DefaultPolicy, pr}
		pr = append(append([]rules.Rule(nil), pr...), g.session[p.Name]...)
		e := g.engines[p.Name]
		if e != nil {
			e.Set(p.DefaultPolicy, pr)
		} else {
			e = rules.NewEngine(p.DefaultPolicy, pr)
			g.engines[p.Name] = e
		}
		var ls []rules.List
		missing := 0
		var failed []string
		for _, id := range p.Lists {
			bl := cfg.List(id)
			if bl == nil || !bl.Enabled {
				continue
			}
			var set *filter.Set
			if g.Lists != nil {
				set = g.Lists.Get(id)
			}
			if set == nil {
				// Selected but not loadable (not downloaded, corrupt or
				// failed its integrity check): endpoints using this profile
				// stay closed instead of running without the list.
				missing++
				name := bl.Name
				if le, ok := g.Lists.(interface{ LoadError(string) error }); ok {
					if err := le.LoadError(id); err != nil && !os.IsNotExist(err) && !errors.Is(err, fs.ErrNotExist) {
						name += " (" + err.Error() + ")"
					} else {
						name += " (not downloaded)"
					}
				}
				failed = append(failed, name)
				continue
			}
			ls = append(ls, rules.List{ID: id, Name: bl.Name, M: set})
		}
		e.SetLists(ls)
		g.listInfo[p.Name] = [2]int{len(ls), missing}
		g.listFail[p.Name] = failed
	}
	for n := range g.engines {
		if !seen[n] {
			delete(g.engines, n)
		}
	}

	// Remove endpoints that no longer exist.
	keep := map[string]bool{}
	for _, e := range cfg.Endpoints {
		keep[e.ID] = true
	}
	for id, in := range g.inst {
		if !keep[id] {
			in.srv.Stop()
			delete(g.inst, id)
		}
	}

	g.order = g.order[:0]
	for _, e := range cfg.Endpoints {
		g.order = append(g.order, e.ID)
		p := cfg.Profile(e.Profile)
		in := g.inst[e.ID]
		if in == nil {
			srv := proxy.New(g.Mon, nil)
			srv.Lookup = g.Lookup
			srv.ProgramBlocked = g.ProgramBlocked
			srv.ProgramBinding = g.ProgramBinding
			if g.Adapter != nil {
				srv.Adapter = g.Adapter
			}
			in = &instance{srv: srv}
			g.inst[e.ID] = in
		}
		in.ep = e
		if p == nil {
			// Unknown profile: never run with someone else's settings.
			in.srv.Stop()
			in.err = errUnknownProfile(e.Profile)
			continue
		}
		if names := g.listFail[p.Name]; len(names) > 0 {
			// Fail closed: never run an endpoint without a list its profile requires.
			wasRunning := in.srv.Running()
			in.srv.Stop()
			in.err = errListsMissing(names)
			if run && e.Enabled && (wasRunning || in.reported != in.err.Error()) {
				g.Mon.Event(monitor.EventError, "Endpoint "+e.Name+": "+in.err.Error())
			}
			in.reported = in.err.Error()
			continue
		}
		in.reported = ""
		st := settingsFor(e, p)
		res, err := in.resolverFor(p)
		if err != nil {
			// Invalid DNS settings: refuse to run rather than silently using plaintext DNS.
			in.srv.Stop()
			in.err = err
			continue
		}
		st.Resolver = res
		in.srv.SetSettings(st)
		in.srv.SetRules(g.engines[p.Name])
		in.srv.SetHardDeny(g.hard)
		in.srv.SetMirror(&g.mirror)
		in.srv.SetQuarantine(g.Ban)
		in.srv.SetObserver(g.Learn)

		shouldRun := run && e.Enabled
		if in.srv.Running() && (!shouldRun || in.listen != e.Listen) {
			in.srv.Stop()
		}
		if shouldRun && !in.srv.Running() {
			if err := in.srv.Start([]string{e.Listen}); err != nil {
				in.err = err
				g.Mon.Event(monitor.EventError, "Endpoint "+e.Name+" could not start: "+err.Error())
			} else {
				in.err = nil
				in.listen = e.Listen
			}
		} else if !shouldRun {
			in.err = nil
		}
	}
}

// resolverFor returns the endpoint's resolver for profile p, rebuilding it
// only when DNS or routing settings changed (so the cache survives).
func (in *instance) resolverFor(p *config.Profile) (dns.Resolver, error) {
	if p.DNS.Mode != "doh" {
		in.resolver, in.dnsKey = nil, ""
		return nil, nil
	}
	b, _ := json.Marshal(struct {
		D config.DNSConfig
		B string
	}{p.DNS, p.BindAdapter})
	if key := string(b); key == in.dnsKey && in.resolver != nil {
		return in.resolver, nil
	}
	opts := dns.DoHOptions{URL: p.DNS.URL, Bootstrap: p.DNS.Bootstrap, Dial: adapterDialer(p.BindAdapter)}
	if pr := dns.PresetByID(p.DNS.Preset); pr != nil {
		opts.Name, opts.URL, opts.Bootstrap = "DoH "+pr.Name, pr.URL, pr.Bootstrap
	}
	doh, err := dns.NewDoH(opts)
	if err != nil {
		return nil, err
	}
	var r dns.Resolver = doh
	if p.DNS.AllowFallback {
		r = dns.WithFallback{Primary: doh, Fallback: dns.System{}}
	}
	in.resolver = r
	in.dnsKey = string(b)
	return r, nil
}

// adapterDialer makes DNS queries leave through the same adapter as the
// profile's traffic. A missing adapter is an error, never a fallback.
func adapterDialer(adapter string) dns.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		if adapter != "" {
			v4, v6, err := netinfo.AdapterIPs(adapter)
			if err != nil {
				return nil, fmt.Errorf("%w: %s", proxy.ErrBind, adapter)
			}
			host, _, _ := net.SplitHostPort(addr)
			local := v4
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				local = v6
			}
			if local == nil {
				return nil, fmt.Errorf("%w: no suitable address on %s", proxy.ErrBind, adapter)
			}
			d.LocalAddr = &net.TCPAddr{IP: local}
		}
		return d.DialContext(ctx, network, addr)
	}
}

// StopAll stops every endpoint but keeps them configured.
func (g *Gateway) StopAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wanted = false
	for _, in := range g.inst {
		in.srv.Stop()
	}
}

// Wanted reports whether the user asked the endpoints to run.
func (g *Gateway) Wanted() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.wanted
}

// RunningCount returns how many endpoints are listening.
func (g *Gateway) RunningCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, in := range g.inst {
		if in.srv.Running() {
			n++
		}
	}
	return n
}

// Addrs returns all addresses currently listening.
func (g *Gateway) Addrs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, id := range g.order {
		if in := g.inst[id]; in != nil {
			out = append(out, in.srv.Addrs()...)
		}
	}
	sort.Strings(out)
	return out
}

// Engine returns the rule engine of a profile (for hit counters).
func (g *Gateway) Engine(profile string) *rules.Engine {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.engines[profile]
}

// Statuses returns one status per endpoint, in configuration order.
func (g *Gateway) Statuses() []Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Status, 0, len(g.order))
	for _, id := range g.order {
		in := g.inst[id]
		if in == nil {
			continue
		}
		st := in.srv.Settings()
		ks, tripped := in.srv.KillSwitchState()
		s := Status{
			ID: in.ep.ID, Name: in.ep.Name, Listen: in.ep.Listen, Profile: in.ep.Profile,
			Enabled: in.ep.Enabled, Running: in.srv.Running(), KillSwitch: ks, Tripped: tripped,
			KSAdapter: st.KillSwitch.Adapter, DenyDirect: st.DenyDirect,
			Route: Route(st), Stats: g.Mon.EndpointStats(in.ep.ID),
			GuardPorts: st.Guard.PortSpec, GuardLAN: st.Guard.BlockLAN,
		}
		switch {
		case st.Upstream.Type != "":
			s.DNS, s.EncryptedDNS = "remote (via upstream)", true
		case st.Resolver != nil:
			s.DNS = st.Resolver.Name()
			_, fb := st.Resolver.(dns.WithFallback)
			s.EncryptedDNS = !fb
		default:
			s.DNS = "Windows DNS (plaintext)"
		}
		if in.err != nil {
			s.Err = in.err.Error()
		}
		if e := in.srv.Rules(); e != nil {
			s.DefaultDeny = e.Default() == rules.Block
		}
		li := g.listInfo[in.ep.Profile]
		s.ListsActive, s.ListsMissing = li[0], li[1]
		out = append(out, s)
	}
	return out
}

// Route describes how an endpoint's traffic leaves the PC.
func Route(st proxy.Settings) string {
	r := "direct"
	switch st.Upstream.Type {
	case "http":
		r = "HTTP → " + st.Upstream.Address
	case "socks5":
		r = "SOCKS5 → " + st.Upstream.Address
	}
	if st.BindAdapter != "" {
		r += " [" + st.BindAdapter + "]"
	}
	if st.DenyDirect && st.Upstream.Type == "" && st.BindAdapter == "" {
		r = "blocked (direct not allowed)"
	}
	return r
}

type errUnknownProfile string

func (e errUnknownProfile) Error() string { return "unknown profile " + string(e) }

// Snapshot is a consistent view of one endpoint for self-tests (CLUCKAUDIT).
type Snapshot struct {
	Endpoint config.Endpoint
	Settings proxy.Settings
	Rules    *rules.Engine
	Running  bool
	Addr     string // actual listening address when running
	Lists    []rules.List
	Missing  int
	Err      string // why an enabled endpoint is not running ("" = none)
}

// Snapshots returns one snapshot per endpoint, in configuration order.
func (g *Gateway) Snapshots() []Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Snapshot
	for _, id := range g.order {
		in := g.inst[id]
		if in == nil {
			continue
		}
		s := Snapshot{Endpoint: in.ep, Settings: in.srv.Settings(), Rules: in.srv.Rules(), Running: in.srv.Running()}
		if a := in.srv.Addrs(); len(a) > 0 {
			s.Addr = a[0]
		}
		if s.Rules != nil {
			s.Lists = s.Rules.Lists()
		}
		s.Missing = g.listInfo[in.ep.Profile][1]
		if in.err != nil {
			s.Err = in.err.Error()
		}
		out = append(out, s)
	}
	return out
}

// Lookup returns the process lookup used by the endpoints.
func (g *Gateway) ProcessLookup() proxy.ProcessLookup { return g.Lookup }

type listsMissingError struct{ names []string }

func (e listsMissingError) Error() string {
	return "blocklist(s) " + strings.Join(e.names, ", ") + " could not be loaded – endpoint kept closed (download or deselect them on the Lists page)"
}

func errListsMissing(names []string) error { return listsMissingError{names} }
