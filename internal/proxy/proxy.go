// Package proxy implements CLUCKPROXY: a small local proxy that speaks HTTP,
// HTTPS (CONNECT) and SOCKS5 on the same port, with optional upstream proxy
// chaining, adapter binding, a fail-closed kill switch and CLUCKBLOCKER rules.
//
// CLUCKPROXY never intercepts TLS and never injects certificates: HTTPS is
// relayed as an opaque byte stream after CONNECT.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/dns"
	"github.com/caffinatedchicken/Cluckify/internal/mirror"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// Settings are the routing parameters of the profile bound to this endpoint.
type Settings struct {
	EndpointID  string // stable endpoint identifier (statistics, ownership)
	Endpoint    string // endpoint display name
	Profile     string // profile name, for display and logs
	LogMode     string // "" = log all (if logging is on), "blocked", "off"
	Upstream    config.Upstream
	BindAdapter string
	KillSwitch  config.KillSwitch
	// DenyDirect refuses connections that would leave without an upstream
	// proxy or a bound adapter ("VPN only" style profiles).
	DenyDirect bool
	// Resolver resolves host names for direct/bound connections (CLUCKDNS).
	// nil = the dialer resolves through the operating system. Never used with
	// an upstream proxy: then host names are passed on unresolved.
	Resolver dns.Resolver
	// Guard holds profile-wide port and local-network restrictions.
	Guard Guard
	// Learning reports connections decided only by the default policy.
	Learning bool
}

// ProcessLookup identifies the local process that owns a client connection.
// client is the client's address, server is the proxy's local address.
type ProcessLookup func(client, server net.Addr) (pid int, app string)

// AdapterCheck reports whether an adapter exists and is usable. Replaceable in tests.
type AdapterCheck func(name string) (exists, usable bool)

// Errors returned by the dialer.
var (
	ErrKillSwitch = errors.New("kill switch active: VPN adapter is down")
	ErrBind       = errors.New("bound adapter is unavailable")
	// ErrDirectDenied is returned when the profile forbids direct connections
	// and neither an upstream proxy nor a bound adapter is configured.
	ErrDirectDenied = errors.New("profile does not allow direct internet connections")
	// ErrDNS is returned when the profile's encrypted resolver fails; the
	// connection is refused instead of falling back to plaintext DNS.
	ErrDNS = errors.New("DNS resolution failed")
	// ErrLAN is returned when a destination resolves to a local-network
	// address and the profile blocks the local network.
	ErrLAN = errors.New(ReasonGuardLAN + ": destination resolves to a local address")
	// ErrSinkhole: the name resolved to 0.0.0.0 or :: – how DNS filters
	// (AdGuard DNS, Quad9, …) answer for a blocked domain. Still refused,
	// but said for what it is.
	ErrSinkhole = errors.New(ReasonGuardLAN + ": the DNS answer was 0.0.0.0/:: – the name is blocked by the DNS provider (sinkhole)")
)

const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 15 * time.Second
	maxConns         = 1024
)

// Server is a CLUCKPROXY instance.
type Server struct {
	Mon     *monitor.Monitor
	Lookup  ProcessLookup
	Adapter AdapterCheck
	// ProgramBlocked reports whether the client process is a program the
	// CLUCKIFY service has blocked (WFP stage C). Such clients are refused
	// before any rule: a WFP block does not always cover loopback (e.g. with
	// a VPN's hard permits), so the proxy must not connect out for them.
	ProgramBlocked func(pid int) (path string, blocked bool)
	// ProgramBinding returns the endpoint a client program is bound to by
	// the CLUCKIFY service (stage E), or "". A bound program is refused on
	// every other endpoint: its identity is the client process (PID → image
	// path), never the port it happens to use. WFP alone cannot guarantee
	// this, because a VPN's hard permits can open loopback.
	ProgramBinding func(pid int) (path, endpoint string)
	// SelfPID is CLUCKIFY's own process id. A client connection owned by it
	// means a proxy loop (e.g. Proxifier redirecting CLUCKIFY's outbound
	// traffic back into CLUCKIFY) and is refused.
	SelfPID int

	lastLoopEvent atomic.Int64

	settings atomic.Pointer[Settings]
	rules    atomic.Pointer[rules.Engine]
	hard     atomic.Pointer[rules.Engine]  // HARD DENY tier, shared by all endpoints
	mirrorH  atomic.Pointer[mirror.Holder] // CLUCKMIRROR, shared by all endpoints
	mirrorAt sync.Map                      // host → unix time of the last CLUCKMIRROR event
	ban      atomic.Pointer[banHolder]
	learn    atomic.Pointer[learnHolder]
	tripped  atomic.Bool

	mu        sync.Mutex
	listeners []net.Listener
	wg        sync.WaitGroup
	stopWatch chan struct{}
	sem       chan struct{}
}

// New creates a server. Call Start to begin listening.
func New(mon *monitor.Monitor, eng *rules.Engine) *Server {
	s := &Server{Mon: mon, Adapter: netinfo.Status, SelfPID: os.Getpid(), sem: make(chan struct{}, maxConns)}
	s.settings.Store(&Settings{})
	s.SetRules(eng)
	return s
}

// SetRules atomically replaces the rule engine used for new connections.
func (s *Server) SetRules(eng *rules.Engine) {
	if eng == nil {
		eng = rules.NewEngine(rules.Allow, nil)
	}
	s.rules.Store(eng)
}

// Quarantine is the CLUCKBAN interface used by the proxy. Only the
// violation kinds below are ever reported – never ordinary rule or
// blocklist hits.
type Quarantine interface {
	Check(app string) (bool, string)
	Violation(app string, kind ban.Kind, detail string)
	Connection(app string)
}

type banHolder struct{ q Quarantine }

// Observer receives connections that only the default policy decided
// (LEARNING mode).
type Observer interface {
	Observe(profile, app, host string, port int, blocked bool)
}

type learnHolder struct{ o Observer }

// SetObserver sets the LEARNING recorder (nil = none).
func (s *Server) SetObserver(o Observer) {
	if o == nil {
		s.learn.Store(nil)
		return
	}
	s.learn.Store(&learnHolder{o})
}

// SetHardDeny sets the HARD DENY engine (nil = none). It is evaluated before
// everything else; its rules can only block.
func (s *Server) SetHardDeny(e *rules.Engine) { s.hard.Store(e) }

// SetMirror sets the shared CLUCKMIRROR holder (nil = off).
func (s *Server) SetMirror(h *mirror.Holder) { s.mirrorH.Store(h) }

// ReasonMirror prefixes CLUCKMIRROR refusals and warnings.
const ReasonMirror = "CLUCKMIRROR"

// mirrorEvent reports a look-alike at most once every 10 minutes per host.
func (s *Server) mirrorEvent(host, msg string) {
	now := time.Now().Unix()
	if v, ok := s.mirrorAt.Load(host); ok && now-v.(int64) < 600 {
		return
	}
	s.mirrorAt.Store(host, now)
	s.Mon.Event(monitor.EventMirror, msg)
}

// SetQuarantine sets the CLUCKBAN manager (nil = none).
func (s *Server) SetQuarantine(q Quarantine) {
	if q == nil {
		s.ban.Store(nil)
		return
	}
	s.ban.Store(&banHolder{q})
}

func (s *Server) quarantine() Quarantine {
	if h := s.ban.Load(); h != nil {
		return h.q
	}
	return nil
}

// ReasonProgramBlocked prefixes refusals of programs blocked by the service.
const ReasonProgramBlocked = "program blocked by the CLUCKIFY service"

// ReasonBoundElsewhere prefixes refusals of programs bound to another
// CLUCKIFY endpoint (stage E).
const ReasonBoundElsewhere = "program is bound to another CLUCKIFY endpoint"

// sameEndpoint compares two host:port addresses (127.0.0.1:3686 forms).
func sameEndpoint(a, b string) bool {
	x, err1 := netip.ParseAddrPort(a)
	y, err2 := netip.ParseAddrPort(b)
	if err1 != nil || err2 != nil {
		return false // unknown: never treat as the same endpoint
	}
	return x.Addr().Unmap() == y.Addr().Unmap() && x.Port() == y.Port()
}

// ReasonHardDeny prefixes block reasons from the HARD DENY tier.
const ReasonHardDeny = "HARD DENY"

// violation reports a policy violation by the client of mc to CLUCKBAN.
// CLUCKIFY's own connections are never reported.
func (s *Server) violation(mc *monitor.Conn, kind ban.Kind, detail string) {
	q := s.quarantine()
	if q == nil || mc.App == "" || (mc.PID != 0 && mc.PID == s.SelfPID) {
		return
	}
	q.Violation(mc.App, kind, detail)
}

// invalidRequest reports a malformed proxy request. The client process is
// only looked up here (rare path), not for every handshake.
func (s *Server) invalidRequest(c net.Conn, detail string) {
	q := s.quarantine()
	if q == nil || s.Lookup == nil {
		return
	}
	pid, app := s.Lookup(c.RemoteAddr(), c.LocalAddr())
	if app == "" || (pid != 0 && pid == s.SelfPID) {
		return
	}
	q.Violation(app, ban.KindInvalid, detail)
}

// Rules returns the current rule engine.
func (s *Server) Rules() *rules.Engine { return s.rules.Load() }

// SetSettings atomically replaces routing settings. Existing connections keep
// their route; the kill switch watcher re-evaluates immediately.
func (s *Server) SetSettings(st Settings) {
	cp := st
	s.settings.Store(&cp)
	s.checkKillSwitch()
}

// Settings returns the current routing settings.
func (s *Server) Settings() Settings { return *s.settings.Load() }

// Start listens on all given addresses. On any failure nothing is left listening.
func (s *Server) Start(addrs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.listeners) > 0 {
		return errors.New("proxy already running")
	}
	var ls []net.Listener
	for _, a := range addrs {
		l, err := net.Listen("tcp", strings.TrimSpace(a))
		if err != nil {
			for _, x := range ls {
				x.Close()
			}
			return fmt.Errorf("cannot listen on %s: %w", a, err)
		}
		ls = append(ls, l)
	}
	s.listeners = ls
	for _, l := range ls {
		ownListeners.Store(l.Addr().String(), struct{}{})
	}
	s.stopWatch = make(chan struct{})
	for _, l := range ls {
		s.wg.Add(1)
		go s.serve(l)
	}
	go s.watch(s.stopWatch)
	s.Mon.Event(monitor.EventInfo, "CLUCKPROXY started on "+strings.Join(s.addrsLocked(), ", ")+s.profileSuffix())
	return nil
}

// Stop closes listeners and all active proxied connections.
func (s *Server) Stop() {
	s.mu.Lock()
	ls := s.listeners
	for _, l := range s.listeners {
		ownListeners.Delete(l.Addr().String())
	}
	s.listeners = nil
	if s.stopWatch != nil {
		close(s.stopWatch)
		s.stopWatch = nil
	}
	s.mu.Unlock()
	if len(ls) == 0 {
		return
	}
	for _, l := range ls {
		l.Close()
	}
	s.wg.Wait()
	s.Mon.CloseOwned(s, "proxy stopped")
	s.Mon.Event(monitor.EventInfo, "CLUCKPROXY stopped on "+addrList(ls))
}

// Running reports whether the proxy is listening.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.listeners) > 0
}

// Addrs returns the actual listening addresses.
func (s *Server) Addrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addrsLocked()
}

func addrList(ls []net.Listener) string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Addr().String())
	}
	return strings.Join(out, ", ")
}

func (s *Server) profileSuffix() string {
	if p := s.settings.Load().Profile; p != "" {
		return " (profile " + p + ")"
	}
	return ""
}

func (s *Server) addrsLocked() []string {
	var out []string
	for _, l := range s.listeners {
		out = append(out, l.Addr().String())
	}
	return out
}

// KillSwitchState returns (enabled, tripped).
func (s *Server) KillSwitchState() (bool, bool) {
	st := s.settings.Load()
	return st.KillSwitch.Enabled, s.tripped.Load()
}

func (s *Server) watch(stop chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.checkKillSwitch()
		}
	}
}

func (s *Server) checkKillSwitch() {
	st := s.settings.Load()
	if !st.KillSwitch.Enabled {
		if s.tripped.Swap(false) {
			s.Mon.Event(monitor.EventKillSwitch, "Kill switch disabled")
		}
		return
	}
	_, ok := s.Adapter(st.KillSwitch.Adapter)
	if !ok {
		if !s.tripped.Swap(true) {
			n := s.Mon.CloseOwned(s, "kill switch")
			s.Mon.Event(monitor.EventKillSwitch, fmt.Sprintf("Kill switch TRIPPED%s: %s is down. %d connection(s) closed, new connections are refused.", s.profileSuffix(), st.KillSwitch.Adapter, n))
		}
	} else if s.tripped.Swap(false) {
		s.Mon.Event(monitor.EventKillSwitch, "Kill switch"+s.profileSuffix()+": "+st.KillSwitch.Adapter+" is back up, connections allowed again")
	}
}

func (s *Server) serve(l net.Listener) {
	defer s.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			c.Close() // over capacity: refuse rather than queue unbounded
			continue
		}
		go func() {
			defer func() { <-s.sem }()
			s.handle(c)
		}()
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok && ra.IP.IsLoopback() {
		noteAccepted(ra.String())
	}
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	switch first[0] {
	case 0x05:
		s.handleSOCKS5(c, br)
	case 0x04:
		// SOCKS4 is not supported (no remote DNS, no IPv6).
		return
	default:
		s.handleHTTP(c, br)
	}
}

// begin registers a connection and identifies the client process.
func (s *Server) begin(c net.Conn, proto, host string, port int) *monitor.Conn {
	mc := &monitor.Conn{Client: c.RemoteAddr().String(), Local: c.LocalAddr().String(), Protocol: proto, Host: host, Port: port,
		Owner: s}
	st := s.settings.Load()
	mc.EndpointID, mc.Endpoint, mc.Profile, mc.LogMode = st.EndpointID, st.Endpoint, st.Profile, st.LogMode
	if mc.Endpoint == "" {
		mc.Endpoint = c.LocalAddr().String()
	}
	if s.Lookup != nil {
		mc.PID, mc.App = s.Lookup(c.RemoteAddr(), c.LocalAddr())
	}
	return s.Mon.Begin(mc)
}

// authorize applies kill switch and rules. Returns a non-empty reason if blocked.
// ReasonLoop is the block reason for proxy loops.
const ReasonLoop = "proxy loop: CLUCKIFY's own connection came back into CLUCKIFY – add a Proxifier rule 'Cluckify.exe → Direct'"

// auditClients are the exact client sockets (local address of the client
// side) that CLUCKAUDIT opens towards an endpoint. Only these may come from
// CLUCKIFY's own process. Exempting a *destination* instead would let a
// connection that another tool (e.g. Proxifier) redirected back into
// CLUCKIFY slip through and loop – the exemption must name the socket.
// The value records whether the connection actually reached CLUCKIFY, so
// the audit can detect interception by another program.
var auditClients sync.Map

// RegisterAuditClient exempts one self-test client socket from loop
// detection. seen reports whether CLUCKIFY received that exact socket;
// done removes the exemption.
func RegisterAuditClient(clientAddr string) (seen func() bool, done func()) {
	auditClients.Store(clientAddr, true)
	return func() bool { return acceptedRecently(clientAddr) }, func() { auditClients.Delete(clientAddr) }
}

// recentAccepts remembers client addresses accepted in the last minute, so
// a self-test can verify that its socket reached CLUCKIFY (the accept may
// happen before the test registers its socket).
var (
	recentMu      sync.Mutex
	recentAccepts = map[string]time.Time{}
)

func noteAccepted(addr string) {
	now := time.Now()
	recentMu.Lock()
	recentAccepts[addr] = now
	if len(recentAccepts) > 4096 {
		for k, t := range recentAccepts {
			if now.Sub(t) > time.Minute {
				delete(recentAccepts, k)
			}
		}
	}
	recentMu.Unlock()
}

func acceptedRecently(addr string) bool {
	recentMu.Lock()
	defer recentMu.Unlock()
	t, ok := recentAccepts[addr]
	return ok && time.Since(t) < time.Minute
}

// ownListeners holds every address any CLUCKPROXY instance listens on, so a
// client asking to connect to CLUCKIFY itself is recognised as a loop even
// when the redirecting tool hides the original process.
var ownListeners sync.Map // "ip:port" → struct{}

func isOwnListener(host string, port int) bool {
	h := strings.Trim(host, "[]")
	ip := net.ParseIP(h)
	if ip == nil {
		if !strings.EqualFold(h, "localhost") {
			return false
		}
		ip = net.IPv4(127, 0, 0, 1)
	}
	if _, ok := ownListeners.Load(net.JoinHostPort(ip.String(), strconv.Itoa(port))); ok {
		return true
	}
	if !ip.IsLoopback() && !ip.IsUnspecified() {
		return false
	}
	found := false
	ownListeners.Range(func(k, _ any) bool {
		lh, lp, err := net.SplitHostPort(k.(string))
		if err != nil || lp != strconv.Itoa(port) {
			return true
		}
		if lip := net.ParseIP(lh); lip != nil && (lip.IsLoopback() || lip.IsUnspecified()) {
			found = true
			return false
		}
		return true
	})
	return found
}

func (s *Server) loopEvent() {
	now := time.Now().Unix()
	if last := s.lastLoopEvent.Load(); now-last >= 30 && s.lastLoopEvent.CompareAndSwap(last, now) {
		s.Mon.Event(monitor.EventError, ReasonLoop)
	}
}

// ServeConn handles one already-accepted client connection (used by
// CLUCKAUDIT simulations over in-memory pipes, which no other program can
// intercept).
func (s *Server) ServeConn(c net.Conn) { s.handle(c) }

func (s *Server) authorize(mc *monitor.Conn) (blocked bool, reason string) {
	if isOwnListener(mc.Host, mc.Port) {
		s.loopEvent()
		return true, ReasonLoop
	}
	if mc.PID != 0 && mc.PID == s.SelfPID {
		if _, ok := auditClients.Load(mc.Client); !ok {
			s.loopEvent()
			return true, ReasonLoop
		}
	}
	req := rules.Request{Host: mc.Host, Port: mc.Port, App: mc.App}
	// 0. Programs blocked by the CLUCKIFY service. Not a CLUCKBAN violation.
	if s.ProgramBlocked != nil && mc.PID != 0 && mc.PID != s.SelfPID {
		if path, blocked := s.ProgramBlocked(mc.PID); blocked {
			return true, ReasonProgramBlocked + ": " + path
		}
	}
	// 0b. Programs bound to a CLUCKIFY endpoint (stage E) may only use that
	// endpoint. Not a CLUCKBAN violation.
	if s.ProgramBinding != nil && mc.PID != 0 && mc.PID != s.SelfPID {
		if path, ep := s.ProgramBinding(mc.PID); ep != "" && !sameEndpoint(mc.Local, ep) {
			return true, ReasonBoundElsewhere + " (" + ep + "): " + path
		}
	}
	// 1. HARD DENY – before everything, cannot be overridden.
	if h := s.hard.Load(); h != nil {
		if d := h.Evaluate(req); d.Action == rules.Block {
			return true, ReasonHardDeny + ": " + d.Reason
		}
	}
	// 1b. CLUCKMIRROR – a name that imitates one of the user's important
	// domains. Confusable characters are refused; other look-alikes are
	// refused only with "block all", otherwise reported and allowed.
	if h := s.mirrorH.Load(); h != nil {
		if c := h.Get(); c != nil {
			if m, ok := c.Check(mc.Host); ok {
				if c.Blocks(m) {
					s.mirrorEvent(m.Host, ReasonMirror+": "+m.Why+" – blocked")
					return true, ReasonMirror + ": " + m.Why
				}
				s.mirrorEvent(m.Host, ReasonMirror+": "+m.Why+" – allowed, be careful")
			}
		}
	}
	// 2. CLUCKBAN quarantine.
	if q := s.quarantine(); q != nil && mc.App != "" && (mc.PID == 0 || mc.PID != s.SelfPID) {
		if in, why := q.Check(mc.App); in {
			return true, why
		}
		q.Connection(mc.App)
	}
	st := s.settings.Load()
	if st.KillSwitch.Enabled {
		if _, ok := s.Adapter(st.KillSwitch.Adapter); !ok {
			return true, "kill switch"
		}
	}
	// 3. CLUCKGUARD (profile ports / local network).
	if why := st.Guard.check(mc.Host, mc.Port); why != "" {
		kind := ban.KindPort
		if strings.HasPrefix(why, ReasonGuardLAN) {
			kind = ban.KindLAN
		}
		s.violation(mc, kind, why)
		return true, why
	}
	d := s.rules.Load().Evaluate(req)
	// 4. LEARNING: only connections no rule or list decided are recorded.
	if d.RuleID == "" && st.Learning && (mc.PID == 0 || mc.PID != s.SelfPID) && !isAuditClient(mc.Client) {
		if h := s.learn.Load(); h != nil {
			h.o.Observe(st.Profile, mc.App, mc.Host, mc.Port, d.Action == rules.Block)
		}
	}
	if d.Action == rules.Block {
		if d.RuleID == "" && st.Learning {
			return true, d.Reason + " (LEARNING: approve it on the Learning page)"
		}
		return true, d.Reason
	}
	return false, ""
}

// Dial connects to host:port according to the current settings. It never
// falls back to a less protected route: if the upstream or bound adapter is
// unavailable, the dial fails (fail-closed).
func (s *Server) Dial(ctx context.Context, host string, port int) (net.Conn, string, error) {
	st := s.settings.Load()
	if st.KillSwitch.Enabled {
		if _, ok := s.Adapter(st.KillSwitch.Adapter); !ok {
			return nil, "", ErrKillSwitch
		}
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	route := "direct"
	var v4, v6 net.IP
	if st.BindAdapter != "" {
		var err error
		v4, v6, err = netinfo.AdapterIPs(st.BindAdapter)
		if err != nil || (v4 == nil && v6 == nil) {
			return nil, "", fmt.Errorf("%w: %s", ErrBind, st.BindAdapter)
		}
		hostForFamily := host
		if st.Upstream.Type == "http" || st.Upstream.Type == "socks5" {
			hostForFamily, _, _ = net.SplitHostPort(st.Upstream.Address)
		}
		ip := net.ParseIP(hostForFamily)
		local := v4
		if (ip != nil && ip.To4() == nil) || local == nil {
			local = v6
		}
		if local == nil {
			return nil, "", fmt.Errorf("%w: no suitable address family on %s", ErrBind, st.BindAdapter)
		}
		d.LocalAddr = &net.TCPAddr{IP: local}
		route = "direct via " + st.BindAdapter
	}
	switch st.Upstream.Type {
	case "http":
		c, err := d.DialContext(ctx, "tcp", st.Upstream.Address)
		if err != nil {
			return nil, "", fmt.Errorf("upstream unreachable: %w", err)
		}
		if err := httpConnect(c, target, st.Upstream); err != nil {
			c.Close()
			return nil, "", err
		}
		return c, "upstream http " + st.Upstream.Address, nil
	case "socks5":
		c, err := d.DialContext(ctx, "tcp", st.Upstream.Address)
		if err != nil {
			return nil, "", fmt.Errorf("upstream unreachable: %w", err)
		}
		if err := socks5Connect(c, host, port, st.Upstream); err != nil {
			c.Close()
			return nil, "", err
		}
		return c, "upstream socks5 " + st.Upstream.Address, nil
	}
	if st.DenyDirect && st.BindAdapter == "" {
		return nil, "", ErrDirectDenied
	}
	if st.Guard.BlockLAN {
		d.Control = lanControl
	}
	if st.Resolver != nil && net.ParseIP(strings.Trim(host, "[]")) == nil {
		return dialResolved(ctx, d, st, host, port, v4, v6, route)
	}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, "", err
	}
	return c, route, nil
}

// dialResolved resolves host with the profile's resolver (CLUCKDNS) and dials
// the addresses in order. A resolver failure is final: there is no fallback
// to the operating system resolver here.
func dialResolved(ctx context.Context, d *net.Dialer, st *Settings, host string, port int, v4, v6 net.IP, route string) (net.Conn, string, error) {
	ips, err := st.Resolver.Resolve(ctx, host)
	if err != nil {
		return nil, "", fmt.Errorf("%w for %s via %s: %v", ErrDNS, host, st.Resolver.Name(), err)
	}
	route += " · " + st.Resolver.Name()
	var last error
	tried := 0
	for _, ip := range ips {
		dd := *d
		if st.BindAdapter != "" {
			local := v4
			if ip.To4() == nil {
				local = v6
			}
			if local == nil {
				continue // address family not available on the bound adapter
			}
			dd.LocalAddr = &net.TCPAddr{IP: local}
		}
		tried++
		c, err := dd.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err == nil {
			return c, route, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	if tried == 0 {
		return nil, "", fmt.Errorf("%w: no address of %s matches the bound adapter's address family", ErrBind, host)
	}
	return nil, "", last
}

// blockedDialErr reports whether a dial error is a policy decision (shown as
// "blocked") rather than a network failure.
func blockedDialErr(err error) bool {
	return errors.Is(err, ErrKillSwitch) || errors.Is(err, ErrDirectDenied) || errors.Is(err, ErrLAN)
}

// relay connects, then copies bytes both ways until either side closes.
func (s *Server) relay(mc *monitor.Conn, client net.Conn, clientR io.Reader, server net.Conn) {
	_ = client.SetDeadline(time.Time{})
	var once sync.Once
	closeBoth := func() { once.Do(func() { client.Close(); server.Close() }) }
	s.Mon.SetCloser(mc, closeBoth)
	s.Mon.Allowed(mc)

	done := make(chan struct{}, 2)
	go func() {
		io.Copy(&countWriter{w: server, n: &mc.Up}, clientR)
		closeWrite(server)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(&countWriter{w: client, n: &mc.Down}, server)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	// Give the other direction a moment to drain after a half-close.
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
	}
	closeBoth()
	s.Mon.Finish(mc, monitor.StatusClosed, "")
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}

func dialCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dialTimeout+5*time.Second)
}

func isAuditClient(addr string) bool {
	_, ok := auditClients.Load(addr)
	return ok
}
