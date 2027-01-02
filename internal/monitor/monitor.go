// Package monitor is CLUCKMONITOR's connection registry for proxied traffic.
//
// It keeps active and recently closed connections in memory, aggregates
// statistics, queues notable events for the UI and optionally writes a
// privacy-friendly JSON-lines log to disk with automatic retention.
package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Status of a connection.
type Status string

const (
	StatusActive  Status = "active"
	StatusClosed  Status = "closed"
	StatusBlocked Status = "blocked"
	StatusFailed  Status = "failed"
)

// Conn is one proxied connection.
type Conn struct {
	ID         uint64
	Start      time.Time
	End        time.Time
	App        string // executable name of the client, if known
	PID        int
	Client     string // client address (local)
	Local      string // the CLUCKIFY listener the client connected to ("127.0.0.1:3686")
	Host       string // requested destination host
	Port       int
	Protocol   string // "HTTP", "HTTPS", "SOCKS5"
	EndpointID string // stable endpoint id (per-endpoint statistics)
	Endpoint   string // endpoint display name
	Profile    string // profile bound to that endpoint
	LogMode    string // "", "blocked" or "off" (per-profile logging)
	Owner      any    // the proxy instance that handles the connection
	Route      string // "direct", "upstream http", "upstream socks5", "direct via <adapter>"
	Status     Status
	Reason     string
	Up         atomic.Int64 // bytes client -> destination
	Down       atomic.Int64 // bytes destination -> client

	closer func()
}

// Snapshot is an immutable copy of a Conn for display.
type Snapshot struct {
	ID         uint64
	Start      time.Time
	End        time.Time
	App        string
	PID        int
	Client     string
	Host       string
	Port       int
	Protocol   string
	EndpointID string
	Endpoint   string
	Profile    string
	LogMode    string
	Route      string
	Status     Status
	Reason     string
	Up         int64
	Down       int64
}

// Duration of the connection so far.
func (s Snapshot) Duration() time.Duration {
	end := s.End
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(s.Start)
}

// EventKind classifies notable events.
type EventKind string

const (
	EventBlocked    EventKind = "blocked"
	EventKillSwitch EventKind = "killswitch"
	EventInfo       EventKind = "info"
	EventError      EventKind = "error"
	EventBan        EventKind = "ban"     // CLUCKBAN quarantine started
	EventBanWarn    EventKind = "banwarn" // CLUCKBAN warning (shared client, not blocked)
	EventLearn      EventKind = "learn"   // LEARNING: new connection blocked, waiting for approval
	EventMirror     EventKind = "mirror"  // CLUCKMIRROR: a look-alike of a protected domain
)

// Event is something the UI may want to notify the user about.
type Event struct {
	Time    time.Time
	Kind    EventKind
	Message string
}

// Stats are aggregate counters since start.
type Stats struct {
	Active, Total, Allowed, Blocked, Failed int64
	Up, Down                                int64
}

// LogOptions controls on-disk logging.
type LogOptions struct {
	Enabled       bool
	Dir           string
	RetentionDays int
	OmitHosts     bool
}

// Monitor is safe for concurrent use.
type Monitor struct {
	mu      sync.Mutex
	nextID  uint64
	active  map[uint64]*Conn
	history []Snapshot // closed/blocked/failed, newest last
	maxHist int

	events           []Event
	stats            Stats
	upDone, downDone int64
	per              map[string]*Stats // finished-connection counters per endpoint id

	logMu  sync.Mutex
	logOpt LogOptions
	logDay string
	logF   *os.File
}

// New creates a monitor keeping up to maxHistory finished connections.
func New(maxHistory int) *Monitor {
	if maxHistory <= 0 {
		maxHistory = 2000
	}
	return &Monitor{active: map[uint64]*Conn{}, maxHist: maxHistory, per: map[string]*Stats{}}
}

// Begin registers a new connection attempt.
func (m *Monitor) Begin(c *Conn) *Conn {
	m.mu.Lock()
	m.nextID++
	c.ID = m.nextID
	if c.Start.IsZero() {
		c.Start = time.Now()
	}
	c.Status = StatusActive
	m.active[c.ID] = c
	m.stats.Total++
	m.perLocked(c.EndpointID).Total++
	m.mu.Unlock()
	return c
}

// SetCloser registers a function that forcibly closes the connection.
func (m *Monitor) SetCloser(c *Conn, f func()) {
	m.mu.Lock()
	c.closer = f
	m.mu.Unlock()
}

// Update modifies a connection's mutable fields under lock.
func (m *Monitor) Update(c *Conn, f func(*Conn)) {
	m.mu.Lock()
	f(c)
	m.mu.Unlock()
}

// Allowed marks that a connection was permitted and is now relaying.
func (m *Monitor) Allowed(c *Conn) {
	m.mu.Lock()
	m.stats.Allowed++
	m.perLocked(c.EndpointID).Allowed++
	m.mu.Unlock()
}

// Finish ends a connection with the given status.
func (m *Monitor) Finish(c *Conn, st Status, reason string) {
	m.mu.Lock()
	if _, ok := m.active[c.ID]; !ok {
		m.mu.Unlock()
		return
	}
	delete(m.active, c.ID)
	c.End = time.Now()
	c.Status = st
	if reason != "" {
		c.Reason = reason
	}
	ps := m.perLocked(c.EndpointID)
	switch st {
	case StatusBlocked:
		m.stats.Blocked++
		ps.Blocked++
	case StatusFailed:
		m.stats.Failed++
		ps.Failed++
	}
	m.upDone += c.Up.Load()
	m.downDone += c.Down.Load()
	ps.Up += c.Up.Load()
	ps.Down += c.Down.Load()
	snap := snapshot(c)
	m.history = append(m.history, snap)
	if over := len(m.history) - m.maxHist; over > 0 {
		m.history = append(m.history[:0:0], m.history[over:]...)
	}
	if st == StatusBlocked {
		m.pushEventLocked(Event{Time: time.Now(), Kind: EventBlocked, Message: blockedMsg(snap)})
	}
	m.mu.Unlock()
	m.writeLog(snap)
}

func blockedMsg(s Snapshot) string {
	who := s.App
	if who == "" {
		who = "unknown app"
	}
	return who + " → " + s.Host + ":" + itoa(s.Port) + " blocked (" + s.Reason + ")"
}

// CloseAll forcibly closes every active connection.
func (m *Monitor) CloseAll(reason string) int { return m.closeWhere(nil, reason) }

// CloseOwned closes the active connections handled by owner (one proxy
// endpoint), leaving other endpoints untouched. Used by the kill switch.
func (m *Monitor) CloseOwned(owner any, reason string) int { return m.closeWhere(owner, reason) }

func (m *Monitor) closeWhere(owner any, reason string) int {
	m.mu.Lock()
	var fs []func()
	for _, c := range m.active {
		if owner != nil && c.Owner != owner {
			continue
		}
		if c.closer != nil {
			fs = append(fs, c.closer)
		}
		c.Reason = reason
	}
	m.mu.Unlock()
	for _, f := range fs {
		f()
	}
	return len(fs)
}

// Event queues a notable event.
func (m *Monitor) Event(kind EventKind, msg string) {
	m.mu.Lock()
	m.pushEventLocked(Event{Time: time.Now(), Kind: kind, Message: msg})
	m.mu.Unlock()
}

func (m *Monitor) pushEventLocked(e Event) {
	m.events = append(m.events, e)
	if len(m.events) > 500 {
		m.events = append(m.events[:0:0], m.events[len(m.events)-500:]...)
	}
}

// DrainEvents returns and clears queued events.
func (m *Monitor) DrainEvents() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev := m.events
	m.events = nil
	return ev
}

func (m *Monitor) perLocked(id string) *Stats {
	s := m.per[id]
	if s == nil {
		s = &Stats{}
		m.per[id] = s
	}
	return s
}

// EndpointStats returns statistics for one endpoint since start.
func (m *Monitor) EndpointStats(id string) Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var s Stats
	if p := m.per[id]; p != nil {
		s = *p
	}
	for _, c := range m.active {
		if c.EndpointID == id {
			s.Active++
			s.Up += c.Up.Load()
			s.Down += c.Down.Load()
		}
	}
	return s
}

// Stats returns current aggregate statistics.
func (m *Monitor) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.stats
	s.Active = int64(len(m.active))
	s.Up, s.Down = m.upDone, m.downDone
	for _, c := range m.active {
		s.Up += c.Up.Load()
		s.Down += c.Down.Load()
	}
	return s
}

// List returns active connections (newest first) followed by history (newest first).
func (m *Monitor) List() []Snapshot {
	m.mu.Lock()
	out := make([]Snapshot, 0, len(m.active)+len(m.history))
	for _, c := range m.active {
		out = append(out, snapshot(c))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	m.mu.Lock()
	for i := len(m.history) - 1; i >= 0; i-- {
		out = append(out, m.history[i])
	}
	m.mu.Unlock()
	return out
}

// ClearHistory removes finished connections from memory.
func (m *Monitor) ClearHistory() {
	m.mu.Lock()
	m.history = nil
	m.mu.Unlock()
}

func snapshot(c *Conn) Snapshot {
	return Snapshot{
		ID: c.ID, Start: c.Start, End: c.End, App: c.App, PID: c.PID, Client: c.Client,
		Host: c.Host, Port: c.Port, Protocol: c.Protocol, Route: c.Route, EndpointID: c.EndpointID, Endpoint: c.Endpoint, Profile: c.Profile, LogMode: c.LogMode,
		Status: c.Status, Reason: c.Reason, Up: c.Up.Load(), Down: c.Down.Load(),
	}
}

// SetLogging configures on-disk logging and applies retention immediately.
func (m *Monitor) SetLogging(o LogOptions) {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	m.logOpt = o
	if m.logF != nil {
		m.logF.Close()
		m.logF = nil
		m.logDay = ""
	}
	if o.Enabled && o.Dir != "" {
		pruneLogs(o.Dir, o.RetentionDays)
	}
}

type logLine struct {
	Time     string `json:"time"`
	Endpoint string `json:"endpoint,omitempty"`
	Profile  string `json:"profile,omitempty"`
	End      string `json:"end"`
	App      string `json:"app,omitempty"`
	PID      int    `json:"pid,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Route    string `json:"route"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

func (m *Monitor) writeLog(s Snapshot) {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	o := m.logOpt
	if !o.Enabled || o.Dir == "" || s.LogMode == "off" || (s.LogMode == "blocked" && s.Status != StatusBlocked) {
		return
	}
	day := time.Now().Format("2006-01-02")
	if m.logF == nil || m.logDay != day {
		if m.logF != nil {
			m.logF.Close()
		}
		if err := os.MkdirAll(o.Dir, 0o700); err != nil {
			return
		}
		f, err := os.OpenFile(filepath.Join(o.Dir, "connections-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		m.logF, m.logDay = f, day
		pruneLogs(o.Dir, o.RetentionDays)
	}
	l := logLine{
		Time: s.Start.Format(time.RFC3339), End: s.End.Format(time.RFC3339), App: s.App, PID: s.PID, Endpoint: s.Endpoint, Profile: s.Profile,
		Host: s.Host, Port: s.Port, Protocol: s.Protocol, Route: s.Route, Status: string(s.Status),
		Reason: s.Reason, Up: s.Up, Down: s.Down,
	}
	if o.OmitHosts {
		l.Host = ""
		l.Reason = redactHost(l.Reason, s.Host)
	}
	b, _ := json.Marshal(l)
	m.logF.Write(append(b, '\n'))
}

func redactHost(s, host string) string {
	if host == "" {
		return s
	}
	return strings.ReplaceAll(s, host, "…")
}

func pruneLogs(dir string, days int) {
	if days <= 0 {
		days = 7
	}
	cut := time.Now().AddDate(0, 0, -days)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "connections-") || !strings.HasSuffix(n, ".jsonl") {
			continue
		}
		d, err := time.ParseInLocation("2006-01-02", strings.TrimSuffix(strings.TrimPrefix(n, "connections-"), ".jsonl"), time.Local)
		if err == nil && d.Before(cut) {
			os.Remove(filepath.Join(dir, n))
		}
	}
}

// SearchLogs scans on-disk logs for lines containing q (case-insensitive).
func SearchLogs(dir, q string, limit int) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	q = strings.ToLower(q)
	var names []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "connections-") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	var out []string
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			l := lines[i]
			if l == "" || (q != "" && !strings.Contains(strings.ToLower(l), q)) {
				continue
			}
			out = append(out, l)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}
