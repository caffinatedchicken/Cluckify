// Package rules implements CLUCKBLOCKER's proxy-level filtering engine.
//
// IMPORTANT: these rules are only enforced for traffic that passes through
// CLUCKPROXY. Applications that do not use the proxy are NOT filtered by this
// engine. See SECURITY.md and THREAT_MODEL.md.
package rules

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Action is what happens when a rule matches.
type Action string

const (
	Allow Action = "allow"
	Block Action = "block"
)

// Rule is a single filtering rule. Rules are evaluated top to bottom and the
// first enabled, non-expired match wins. If nothing matches, the default
// policy applies.
type Rule struct {
	ID      string     `json:"id"`
	Enabled bool       `json:"enabled"`
	Action  Action     `json:"action"`
	Host    string     `json:"host"`            // "example.com" (also matches subdomains), "*.example.com", "1.2.3.4", "10.0.0.0/8", "*" or "" = any
	Ports   string     `json:"ports,omitempty"` // "", "443", "80,443", "1000-2000"
	App     string     `json:"app,omitempty"`   // executable name, e.g. "firefox.exe"; "" = any
	Note    string     `json:"note,omitempty"`
	Expires *time.Time `json:"expires,omitempty"` // nil = permanent
}

// Request describes a connection attempt to be checked.
type Request struct {
	Host string // domain name or IP literal (no brackets)
	Port int
	App  string // executable name of the client process, if known
}

// Decision is the result of an evaluation.
type Decision struct {
	Action Action
	RuleID string // "" when the default policy decided
	Reason string
}

// Validate checks a rule for obvious errors.
func (r *Rule) Validate() error {
	if r.Action != Allow && r.Action != Block {
		return fmt.Errorf("invalid action %q", r.Action)
	}
	h := strings.TrimSpace(r.Host)
	if strings.Contains(h, "/") {
		if _, _, err := net.ParseCIDR(h); err != nil {
			return fmt.Errorf("invalid CIDR %q", h)
		}
	} else if strings.ContainsAny(h, " \t:") && net.ParseIP(h) == nil {
		return fmt.Errorf("invalid host %q", h)
	}
	if _, err := parsePorts(r.Ports); err != nil {
		return err
	}
	return nil
}

type portRange struct{ lo, hi int }

// PortSet is a parsed port specification ("80,443", "1000-2000"). The empty
// set means "any port".
type PortSet []portRange

// ParsePortSet parses a port specification in the same syntax as rules.
func ParsePortSet(s string) (PortSet, error) {
	r, err := parsePorts(s)
	return PortSet(r), err
}

// Any reports whether the set allows every port.
func (p PortSet) Any() bool { return len(p) == 0 }

// Contains reports whether port is in the set (always true for an empty set).
func (p PortSet) Contains(port int) bool {
	if len(p) == 0 {
		return true
	}
	for _, r := range p {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

func parsePorts(s string) ([]portRange, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return nil, nil
	}
	var out []portRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if i := strings.Index(part, "-"); i >= 0 {
			lo, hi = part[:i], part[i+1:]
		}
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		h, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
			return nil, fmt.Errorf("invalid port specification %q", part)
		}
		out = append(out, portRange{l, h})
	}
	return out, nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// matchHost reports whether pattern matches host.
func matchHost(pattern, host string) bool {
	p := normalizeHost(pattern)
	h := normalizeHost(host)
	if p == "" || p == "*" {
		return true
	}
	if strings.Contains(p, "/") {
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return false
		}
		ip := net.ParseIP(h)
		return ip != nil && n.Contains(ip)
	}
	if pip := net.ParseIP(p); pip != nil {
		ip := net.ParseIP(h)
		return ip != nil && ip.Equal(pip)
	}
	p = strings.TrimPrefix(p, "*.")
	return h == p || strings.HasSuffix(h, "."+p)
}

func matchApp(pattern, app string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	a := strings.ToLower(filepath.Base(strings.ReplaceAll(app, `\`, "/")))
	if a == "" || a == "." {
		return false
	}
	if ok, _ := filepath.Match(p, a); ok {
		return true
	}
	return a == p || a == p+".exe"
}

func (r *Rule) matches(req Request, now time.Time) bool {
	if !r.Enabled {
		return false
	}
	if r.Expires != nil && now.After(*r.Expires) {
		return false
	}
	if !matchHost(r.Host, req.Host) {
		return false
	}
	if !matchApp(r.App, req.App) {
		return false
	}
	pr, err := parsePorts(r.Ports)
	if err != nil {
		return false
	}
	if len(pr) > 0 {
		ok := false
		for _, x := range pr {
			if req.Port >= x.lo && req.Port <= x.hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ListMatcher is a domain blocklist (implemented by filter.Set).
type ListMatcher interface {
	Match(host string) bool
}

// List is a blocklist attached to an engine.
type List struct {
	ID, Name string
	M        ListMatcher
}

// Engine evaluates requests against a rule set. Safe for concurrent use.
//
// Order of evaluation: the user's own rules (first match wins), then the
// profile's blocklists, then the default policy. An explicit allow rule can
// therefore always override a blocklist false positive.
type Engine struct {
	mu    sync.RWMutex
	lists []List
	rules []Rule
	def   Action
	hits  map[string]uint64
	nowFn func() time.Time
}

// NewEngine creates an engine with the given default policy.
func NewEngine(def Action, rs []Rule) *Engine {
	e := &Engine{hits: map[string]uint64{}, nowFn: time.Now}
	e.Set(def, rs)
	return e
}

// Set atomically replaces the rule set and default policy.
func (e *Engine) Set(def Action, rs []Rule) {
	if def != Block {
		def = Allow
	}
	cp := make([]Rule, len(rs))
	copy(cp, rs)
	e.mu.Lock()
	e.def = def
	e.rules = cp
	e.mu.Unlock()
}

// SetLists atomically replaces the blocklists.
func (e *Engine) SetLists(ls []List) {
	cp := append([]List(nil), ls...)
	e.mu.Lock()
	e.lists = cp
	e.mu.Unlock()
}

// Lists returns a copy of the attached blocklists.
func (e *Engine) Lists() []List {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]List(nil), e.lists...)
}

// Peek evaluates a request without counting hits (used by self-tests).
func (e *Engine) Peek(req Request) Decision {
	now := e.nowFn()
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.rules {
		r := &e.rules[i]
		if r.matches(req, now) {
			return Decision{Action: r.Action, RuleID: r.ID, Reason: describe(r)}
		}
	}
	if net.ParseIP(strings.Trim(req.Host, "[]")) == nil {
		for _, l := range e.lists {
			if l.M != nil && l.M.Match(req.Host) {
				return Decision{Action: Block, RuleID: "list:" + l.ID, Reason: "blocklist: " + l.Name}
			}
		}
	}
	if e.def == Block {
		return Decision{Action: Block, Reason: "default policy: deny"}
	}
	return Decision{Action: Allow, Reason: "default policy: allow"}
}

// ListCount returns how many blocklists are attached.
func (e *Engine) ListCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.lists)
}

// Default returns the default policy.
func (e *Engine) Default() Action {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.def
}

// Evaluate decides whether req is allowed.
func (e *Engine) Evaluate(req Request) Decision {
	now := e.nowFn()
	e.mu.RLock()
	var d Decision
	found := false
	for i := range e.rules {
		r := &e.rules[i]
		if r.matches(req, now) {
			d = Decision{Action: r.Action, RuleID: r.ID, Reason: describe(r)}
			found = true
			break
		}
	}
	def := e.def
	if !found && net.ParseIP(strings.Trim(req.Host, "[]")) == nil {
		for _, l := range e.lists {
			if l.M != nil && l.M.Match(req.Host) {
				d = Decision{Action: Block, RuleID: "list:" + l.ID, Reason: "blocklist: " + l.Name}
				found = true
				break
			}
		}
	}
	e.mu.RUnlock()
	if !found {
		reason := "default policy: allow"
		if def == Block {
			reason = "default policy: deny"
		}
		return Decision{Action: def, Reason: reason}
	}
	e.mu.Lock()
	e.hits[d.RuleID]++
	e.mu.Unlock()
	return d
}

// Hits returns the number of matches recorded for a rule since start.
func (e *Engine) Hits(id string) uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.hits[id]
}

func describe(r *Rule) string {
	s := string(r.Action) + " " + orAny(r.Host)
	if r.Ports != "" {
		s += ":" + r.Ports
	}
	if r.App != "" {
		s += " (" + r.App + ")"
	}
	return "rule: " + s
}

func orAny(s string) string {
	if strings.TrimSpace(s) == "" {
		return "*"
	}
	return s
}

// ErrEmpty is returned when a rule has nothing to match on at all.
var ErrEmpty = errors.New("rule must specify host, ports or app")

// PruneExpired returns rs without rules whose expiry has passed.
func PruneExpired(rs []Rule, now time.Time) []Rule {
	out := rs[:0:0]
	for _, r := range rs {
		if r.Expires != nil && now.After(*r.Expires) {
			continue
		}
		out = append(out, r)
	}
	return out
}
