// Package ban is CLUCKBAN: a Fail2Ban-inspired, purely defensive quarantine.
//
// An application that repeatedly violates the protection policy within a
// time window (forbidden ports, local-network access, invalid proxy
// requests, optional connection floods) is temporarily refused on every
// endpoint. It is never triggered by ordinary blocklist or rule hits – the
// caller only reports the violation kinds defined here. Nothing is ever done
// against the remote side.
package ban

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind of violation.
type Kind string

const (
	KindPort    Kind = "forbidden port"
	KindLAN     Kind = "local network"
	KindInvalid Kind = "invalid proxy request"
	KindFlood   Kind = "connection flood"
)

// Settings of the quarantine.
type Settings struct {
	Enabled   bool
	Threshold int           // violations within Window that trigger quarantine
	Window    time.Duration //
	Duration  time.Duration // length of a quarantine
	Flood     int           // new connections per 10 s that count as a flood; 0 = off
	Whitelist []string      // executable names that are never quarantined
	// QuarantineShared also blocks shared clients (browsers, Proxifier).
	// Off by default: their violations can be caused by any web page or by
	// another program behind a relay, so blocking them would let a remote
	// page cut off the user's internet. They are only warned about.
	QuarantineShared bool
}

// shared lists clients whose traffic is driven by remote content or that
// forward traffic for other programs. CLUCKIFY cannot tell which page or
// program caused a violation, so by default they are warned about, not
// blocked.
var shared = map[string]bool{
	"proxifier.exe": true, "chrome.exe": true, "msedge.exe": true, "firefox.exe": true,
	"brave.exe": true, "opera.exe": true, "vivaldi.exe": true, "librewolf.exe": true,
	"waterfox.exe": true, "iexplore.exe": true, "chromium.exe": true, "thorium.exe": true,
	"floorp.exe": true, "zen.exe": true, "arc.exe": true, "yandex.exe": true,
}

// Shared reports whether app is a browser or relay (warn-only by default).
func Shared(app string) bool { return shared[key(app)] }

// Defaults used for zero values.
const (
	DefaultThreshold = 10
	DefaultWindow    = 60 * time.Second
	DefaultDuration  = 10 * time.Minute
	floodWindow      = 10 * time.Second
)

// neverQuarantine lists CLUCKIFY itself and Windows processes whose
// quarantine could break the system or be abused against the user.
var neverQuarantine = map[string]bool{
	"cluckify.exe": true, "system": true, "svchost.exe": true, "lsass.exe": true,
	"services.exe": true, "wininit.exe": true, "csrss.exe": true, "smss.exe": true,
	"winlogon.exe": true, "explorer.exe": true,
}

// Entry is one quarantined application.
type Entry struct {
	App    string // executable name as reported
	Since  time.Time
	Until  time.Time
	Count  int           // violations that led to it
	Window time.Duration // window they happened in
	Kind   Kind          // most frequent violation kind
	Last   string        // last violation detail
	Reason string        // plain-language explanation (English, for logs)
	// Blocking is false for a warning about a shared client (browser,
	// Proxifier) that is not quarantined.
	Blocking bool
}

// Event is passed to OnQuarantine.
type Event = Entry

// Manager keeps violation counters and quarantines. Safe for concurrent use.
type Manager struct {
	mu    sync.Mutex
	s     Settings
	white map[string]bool
	viol  map[string][]violation
	conns map[string][]time.Time
	q     map[string]*Entry

	// Now is replaceable in tests.
	Now func() time.Time
	// OnQuarantine is called (outside the lock) when an app is quarantined.
	OnQuarantine func(Entry)
}

type violation struct {
	at     time.Time
	kind   Kind
	detail string
}

// New returns a disabled manager.
func New() *Manager {
	return &Manager{viol: map[string][]violation{}, conns: map[string][]time.Time{}, q: map[string]*Entry{}, white: map[string]bool{}, Now: time.Now}
}

// Configure replaces the settings. Disabling releases all quarantines.
func (m *Manager) Configure(s Settings) {
	if s.Threshold <= 0 {
		s.Threshold = DefaultThreshold
	}
	if s.Window <= 0 {
		s.Window = DefaultWindow
	}
	if s.Duration <= 0 {
		s.Duration = DefaultDuration
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s = s
	m.white = map[string]bool{}
	if !s.QuarantineShared {
		for k, e := range m.q {
			if shared[k] && e.Blocking {
				delete(m.q, k)
			}
		}
	}
	for _, w := range s.Whitelist {
		if w = key(w); w != "" {
			m.white[w] = true
			delete(m.q, w)
		}
	}
	if !s.Enabled {
		m.q = map[string]*Entry{}
		m.viol = map[string][]violation{}
		m.conns = map[string][]time.Time{}
	}
}

// Settings returns the effective settings.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s
}

func key(app string) string { return strings.ToLower(strings.TrimSpace(app)) }

// Exempt reports whether app can never be quarantined.
func (m *Manager) exempt(k string) bool { return k == "" || neverQuarantine[k] || m.white[k] }

// Violation records one policy violation by app. It may start a quarantine.
func (m *Manager) Violation(app string, kind Kind, detail string) {
	k := key(app)
	m.mu.Lock()
	if !m.s.Enabled || m.exempt(k) {
		m.mu.Unlock()
		return
	}
	if e := m.q[k]; e != nil && m.Now().Before(e.Until) && (e.Blocking || !m.s.QuarantineShared) {
		m.mu.Unlock()
		return // already quarantined or warned under the current policy
	}
	now := m.Now()
	v := append(prune(m.viol[k], now.Add(-m.s.Window)), violation{now, kind, detail})
	m.viol[k] = v
	var ev *Entry
	if len(v) >= m.s.Threshold {
		ev = m.start(k, app, v, now)
	}
	cb := m.OnQuarantine
	m.mu.Unlock()
	if ev != nil && cb != nil {
		cb(*ev)
	}
}

// Connection records a new connection by app for flood detection.
func (m *Manager) Connection(app string) {
	k := key(app)
	m.mu.Lock()
	if !m.s.Enabled || m.s.Flood <= 0 || m.exempt(k) {
		m.mu.Unlock()
		return
	}
	now := m.Now()
	c := m.conns[k]
	i := 0
	for i < len(c) && c[i].Before(now.Add(-floodWindow)) {
		i++
	}
	c = append(c[i:], now)
	m.conns[k] = c
	flood := len(c) > m.s.Flood
	if flood {
		m.conns[k] = nil
	}
	m.mu.Unlock()
	if flood {
		m.Violation(app, KindFlood, fmt.Sprintf("more than %d new connections in 10 s", m.s.Flood))
	}
}

func prune(v []violation, after time.Time) []violation {
	i := 0
	for i < len(v) && v[i].at.Before(after) {
		i++
	}
	return append([]violation(nil), v[i:]...)
}

func (m *Manager) start(k, app string, v []violation, now time.Time) *Entry {
	counts := map[Kind]int{}
	top := v[0].kind
	for _, x := range v {
		counts[x.kind]++
		if counts[x.kind] > counts[top] {
			top = x.kind
		}
	}
	e := &Entry{App: app, Since: now, Until: now.Add(m.s.Duration), Count: len(v), Window: m.s.Window, Kind: top, Last: v[len(v)-1].detail}
	e.Blocking = m.s.QuarantineShared || !shared[k]
	if e.Blocking {
		e.Reason = fmt.Sprintf("CLUCKBAN quarantine until %s: %d violations in %s (mostly %s; last: %s)",
			e.Until.Format("15:04"), e.Count, m.s.Window, top, e.Last)
	} else {
		e.Reason = fmt.Sprintf("CLUCKBAN warning (not quarantined – browser or relay, a web page or another program can cause this): %d violations in %s (mostly %s; last: %s)",
			e.Count, m.s.Window, top, e.Last)
	}
	m.q[k] = e
	delete(m.viol, k)
	cp := *e
	return &cp
}

// Check reports whether app is quarantined right now, with the reason.
func (m *Manager) Check(app string) (bool, string) {
	k := key(app)
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.q[k]
	if e == nil {
		return false, ""
	}
	if !m.Now().Before(e.Until) {
		delete(m.q, k)
		return false, ""
	}
	if !e.Blocking {
		return false, ""
	}
	return true, e.Reason
}

// List returns current quarantines, earliest first.
func (m *Manager) List() []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	var out []Entry
	for k, e := range m.q {
		if !now.Before(e.Until) {
			delete(m.q, k)
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

// Release ends the quarantine of app now and clears its counters.
func (m *Manager) Release(app string) bool {
	k := key(app)
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.q[k]
	delete(m.q, k)
	delete(m.viol, k)
	delete(m.conns, k)
	return ok
}

// Reset clears all counters, warnings and quarantines.
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.q = map[string]*Entry{}
	m.viol = map[string][]violation{}
	m.conns = map[string][]time.Time{}
}
