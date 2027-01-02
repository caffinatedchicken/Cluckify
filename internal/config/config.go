// Package config loads, saves, imports and exports CLUCKIFY settings.
//
// Settings live in a single JSON file in the user's config directory
// (%APPDATA%\Cluckify\config.json on Windows). Nothing is ever sent anywhere.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/dns"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// DefaultListen is the default CLUCKPROXY address.
const DefaultListen = "127.0.0.1:3686"

// Upstream describes an optional upstream proxy for chaining.
type Upstream struct {
	Type     string `json:"type"` // "", "http" or "socks5"
	Address  string `json:"address,omitempty"`
	Username string `json:"username,omitempty"`
	// Password is stored protected (DPAPI on Windows) when a Protector is set.
	Password string `json:"password,omitempty"`
}

// KillSwitch makes the proxy fail closed when a VPN adapter goes away.
type KillSwitch struct {
	Enabled bool   `json:"enabled"`
	Adapter string `json:"adapter,omitempty"` // interface name that must be up
}

// Profile is a named protection profile (e.g. "Maximum privacy", "VPN only").
// Every proxy endpoint is bound to exactly one profile.
type Profile struct {
	Name        string     `json:"name"`
	Upstream    Upstream   `json:"upstream"`
	BindAdapter string     `json:"bindAdapter,omitempty"`
	KillSwitch  KillSwitch `json:"killSwitch"`
	// DenyDirect: fail closed unless an upstream proxy or a bound adapter is used.
	DenyDirect    bool         `json:"denyDirect,omitempty"`
	LogMode       string       `json:"logMode,omitempty"` // "" (all), "blocked", "off"
	DNS           DNSConfig    `json:"dns,omitempty"`
	Lists         []string     `json:"lists,omitempty"` // ids of blocklists used by this profile
	DefaultPolicy rules.Action `json:"defaultPolicy"`
	Rules         []rules.Rule `json:"rules"`
	// Guard holds profile-wide restrictions (CLUCKGUARD) that are checked
	// before any rule; allow rules and lists cannot override them.
	Guard Guard `json:"guard,omitempty"`
	// Learning records connections that only the default policy decided,
	// so the user can approve them (LEARNING / LOCKDOWN templates).
	Learning bool `json:"learning,omitempty"`
}

// Guard is the user-mode part of CLUCKGUARD for traffic through an endpoint.
type Guard struct {
	// AllowedPorts limits destination ports ("80,443"); "" = any port.
	AllowedPorts string `json:"allowedPorts,omitempty"`
	// BlockLAN refuses destinations in local networks (private, loopback,
	// link-local, unique-local, local host names), also when a public name
	// resolves to such an address.
	BlockLAN bool `json:"blockLAN,omitempty"`
}

// Validate checks the guard settings.
func (g Guard) Validate() error {
	if _, err := rules.ParsePortSet(g.AllowedPorts); err != nil {
		return fmt.Errorf("allowed ports: %w", err)
	}
	return nil
}

// Profile templates. They only set the guard; everything else in a profile
// (upstream, DNS, lists, rules) is kept.
const (
	TemplateNormal   = "normal"
	TemplateStrict   = "strict"
	TemplateLearning = "learning"
	TemplateLockdown = "lockdown"
)

// Template is the protection part of a profile set by a template.
type Template struct {
	Guard    Guard
	Policy   rules.Action
	Learning bool
}

// TemplateFor returns a template. Upstream, DNS, lists and rules of a
// profile are never touched by templates.
//
//	NORMAL   – allow by default, no guard, no learning
//	STRICT   – ports 80,443 only, no local network
//	LEARNING – allow by default, record unknown connections for review
//	LOCKDOWN – deny by default + STRICT guard; unknown connections are
//	           blocked and listed for approval
func TemplateFor(name string) (Template, bool) {
	strict := Guard{AllowedPorts: "80,443", BlockLAN: true}
	switch name {
	case TemplateNormal:
		return Template{Policy: rules.Allow}, true
	case TemplateStrict:
		return Template{Guard: strict, Policy: rules.Allow}, true
	case TemplateLearning:
		return Template{Policy: rules.Allow, Learning: true}, true
	case TemplateLockdown:
		return Template{Guard: strict, Policy: rules.Block, Learning: true}, true
	}
	return Template{}, false
}

// TemplateGuard returns the guard settings of a template.
func TemplateGuard(name string) (Guard, bool) {
	t, ok := TemplateFor(name)
	return t.Guard, ok
}

// BlockList is a registered blocklist. Its data lives in the list store
// (internal/filter); this is only the configuration.
type BlockList struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url,omitempty"` // https source; "" for imported files
	License string `json:"license,omitempty"`
	Enabled bool   `json:"enabled"`
}

var listIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// List returns the registered list with id, or nil.
func (c *Config) List(id string) *BlockList {
	for i := range c.Lists {
		if c.Lists[i].ID == id {
			return &c.Lists[i]
		}
	}
	return nil
}

// AddList registers a list, deriving a unique id from want (or the name).
func (c *Config) AddList(want string, l BlockList) *BlockList {
	base := strings.Trim(listIDClean(want), "-")
	if base == "" {
		base = strings.Trim(listIDClean(l.Name), "-")
	}
	if base == "" {
		base = "list"
	}
	if len(base) > 48 {
		base = base[:48]
	}
	id := base
	for i := 2; c.List(id) != nil; i++ {
		id = fmt.Sprintf("%s-%d", base, i)
	}
	l.ID = id
	c.Lists = append(c.Lists, l)
	return &c.Lists[len(c.Lists)-1]
}

func listIDClean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return '-'
	}, s)
}

// RemoveList unregisters a list and removes it from every profile.
func (c *Config) RemoveList(id string) {
	out := c.Lists[:0:0]
	for _, l := range c.Lists {
		if l.ID != id {
			out = append(out, l)
		}
	}
	c.Lists = out
	for i := range c.Profiles {
		c.Profiles[i].Lists = removeString(c.Profiles[i].Lists, id)
	}
}

// ToggleProfileList adds or removes a list from a profile; returns the new state.
func (c *Config) ToggleProfileList(profile, id string) (bool, error) {
	p := c.Profile(profile)
	if p == nil || c.List(id) == nil {
		return false, errors.New("unknown profile or list")
	}
	for _, x := range p.Lists {
		if x == id {
			p.Lists = removeString(p.Lists, id)
			return false, nil
		}
	}
	p.Lists = append(p.Lists, id)
	return true, nil
}

// ProfilesUsingList lists the profiles that use a blocklist.
func (c *Config) ProfilesUsingList(id string) []string {
	var out []string
	for _, p := range c.Profiles {
		for _, x := range p.Lists {
			if x == id {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

func removeString(ss []string, v string) []string {
	out := ss[:0:0]
	for _, s := range ss {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

// DNSConfig selects how a profile resolves host names for direct and
// adapter-bound connections (CLUCKDNS). With an upstream proxy, host names are
// always passed to the upstream unresolved (remote DNS) and this is unused.
type DNSConfig struct {
	Mode          string   `json:"mode,omitempty"`   // "" or "system" (Windows DNS), "doh"
	Preset        string   `json:"preset,omitempty"` // preset id (see internal/dns)
	URL           string   `json:"url,omitempty"`    // custom DoH URL when Preset is ""
	Bootstrap     []string `json:"bootstrap,omitempty"`
	AllowFallback bool     `json:"allowFallback,omitempty"` // fall back to Windows DNS (weakens privacy)
}

// Validate checks the DNS settings.
func (d DNSConfig) Validate() error {
	switch d.Mode {
	case "", "system":
		return nil
	case "doh":
	default:
		return fmt.Errorf("unknown DNS mode %q", d.Mode)
	}
	if d.Preset != "" {
		if dns.PresetByID(d.Preset) == nil {
			return fmt.Errorf("unknown DNS preset %q", d.Preset)
		}
		return nil
	}
	_, err := dns.NewDoH(dns.DoHOptions{URL: d.URL, Bootstrap: d.Bootstrap})
	return err
}

// Endpoint is one local proxy listener with its own profile.
type Endpoint struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Listen  string `json:"listen"` // host:port, loopback unless AllowLAN
	Enabled bool   `json:"enabled"`
	Profile string `json:"profile"`
}

// Logging controls the optional on-disk connection log.
type Logging struct {
	Enabled       bool `json:"enabled"`
	RetentionDays int  `json:"retentionDays"`
	OmitHosts     bool `json:"omitHosts"` // privacy mode: don't write destinations
}

// UI holds interface preferences.
type UI struct {
	Theme          string `json:"theme"`    // "dark" or "light"
	Language       string `json:"language"` // "", "en" or "da" ("" = Windows language)
	MinimizeToTray bool   `json:"minimizeToTray"`
	Notifications  bool   `json:"notifications"` // legacy: notifications for blocked connections
	// NotifyLevel: "all", "important" (kill switch, quarantine, errors) or
	// "off". Empty = derived from Notifications (older configs).
	NotifyLevel string `json:"notifyLevel,omitempty"`
	StartProxy  bool   `json:"startProxy"`
	// NotifyCats configures each notification category separately. nil =
	// derived from NotifyLevel (older configs), with critical warnings on.
	NotifyCats *NotifyCats `json:"notifyCats,omitempty"`
	// CheckUpdates asks GitHub for a newer release when CLUCKIFY opens.
	// Off by default: no network request without the user's choice.
	CheckUpdates bool `json:"checkUpdates,omitempty"`
}

// NotifyCats says which notification categories may show pop-ups.
// Critical warnings (lost protection, failed enforcement, integrity) are
// independent of the others and on by default.
type NotifyCats struct {
	Info     bool `json:"info"`     // confirmations, list updates, hints
	Blocked  bool `json:"blocked"`  // individual refused connections
	Security bool `json:"security"` // quarantine, LEARNING, kill switch restored, errors
	Critical bool `json:"critical"` // lost protection, failed enforcement, integrity
}

// Categories returns the effective notification categories. Older
// configurations are translated from their level; critical warnings are
// always on in that translation – the old "off" never covered them
// knowingly.
func (u UI) Categories() NotifyCats {
	if u.NotifyCats != nil {
		return *u.NotifyCats
	}
	switch u.Notify() {
	case NotifyAll:
		return NotifyCats{Info: true, Blocked: true, Security: true, Critical: true}
	case NotifyOff:
		return NotifyCats{Critical: true}
	}
	return NotifyCats{Security: true, Critical: true}
}

// Notification levels.
const (
	NotifyAll       = "all"
	NotifyImportant = "important"
	NotifyOff       = "off"
)

// Notify returns the effective notification level.
func (u UI) Notify() string {
	switch u.NotifyLevel {
	case NotifyAll, NotifyImportant, NotifyOff:
		return u.NotifyLevel
	}
	if u.Notifications {
		return NotifyAll
	}
	return NotifyImportant
}

// Config is the whole settings file.
type Config struct {
	Version int `json:"version"`
	// Listen is the pre-0.2 listener list; migrated into Endpoints on load.
	Listen        []string    `json:"listen,omitempty"`
	Endpoints     []Endpoint  `json:"endpoints"`
	Lists         []BlockList `json:"lists,omitempty"` // blocklist registry (CLUCKFILTER)
	AllowLAN      bool        `json:"allowLAN"`
	ActiveProfile string      `json:"activeProfile"` // profile selected for editing in the UI
	Profiles      []Profile   `json:"profiles"`
	Logging       Logging     `json:"logging"`
	UI            UI          `json:"ui"`
	// HardDeny rules block on every endpoint and are evaluated before
	// everything else; no allow rule, list or profile can override them.
	HardDeny []rules.Rule `json:"hardDeny,omitempty"`
	// Ban configures CLUCKBAN (quarantine after repeated violations).
	Ban Ban `json:"ban,omitempty"`
	// RememberedLocks mirrors the programs the WFP service blocks or locks
	// (path, kind, port – never filters), so CLUCKIFY can offer to put them
	// back after the service was reinstalled. Written by the GUI only.
	RememberedLocks  []RememberedLock `json:"rememberedLocks,omitempty"`
	RememberedStrict bool             `json:"rememberedStrict,omitempty"`
	// Mirror configures CLUCKMIRROR (look-alike domains). On by default.
	Mirror Mirror `json:"mirror,omitempty"`
}

// Mirror is the CLUCKMIRROR configuration. Zero value = on, default list,
// confusable look-alikes blocked, other look-alikes only warned about.
type Mirror struct {
	Off       bool     `json:"off,omitempty"`
	BlockAll  bool     `json:"blockAll,omitempty"`  // also block "name" and "typo" look-alikes
	Protected []string `json:"protected,omitempty"` // empty = mirror.DefaultProtected
	Allowed   []string `json:"allowed,omitempty"`   // names the user approved
}

// RememberedLock is one program the service blocked ("" kind) or locked to
// a CLUCKIFY port ("proxy" kind, Endpoint set).
type RememberedLock struct {
	Path     string `json:"path"`
	Kind     string `json:"kind,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

// Ban is the CLUCKBAN configuration. Zero values mean defaults.
type Ban struct {
	Enabled     bool     `json:"enabled"`
	Threshold   int      `json:"threshold,omitempty"`   // violations within WindowSec
	WindowSec   int      `json:"windowSec,omitempty"`   // default 60
	Minutes     int      `json:"minutes,omitempty"`     // quarantine length, default 10
	FloodPer10s int      `json:"floodPer10s,omitempty"` // 0 = flood detection off
	Whitelist   []string `json:"whitelist,omitempty"`   // executable names never quarantined
	// QuarantineShared also quarantines browsers and Proxifier (off: they
	// are only warned about, because a web page can cause their violations).
	QuarantineShared bool `json:"quarantineShared,omitempty"`
}

// Validate checks ranges.
func (b Ban) Validate() error {
	switch {
	case b.Threshold < 0 || b.Threshold > 10000:
		return errors.New("CLUCKBAN: threshold must be 1–10000")
	case b.WindowSec < 0 || b.WindowSec > 86400:
		return errors.New("CLUCKBAN: window must be 1–86400 seconds")
	case b.Minutes < 0 || b.Minutes > 7*24*60:
		return errors.New("CLUCKBAN: quarantine length must be 1 minute – 7 days")
	case b.FloodPer10s < 0 || b.FloodPer10s > 100000:
		return errors.New("CLUCKBAN: flood limit must be 0 (off) – 100000")
	}
	for _, w := range b.Whitelist {
		if strings.ContainsAny(w, `/\:`) {
			return fmt.Errorf("CLUCKBAN whitelist: %q must be an executable name such as firefox.exe", w)
		}
	}
	return nil
}

// ValidateHardDeny checks one HARD DENY rule: it must block and must match
// something specific (a blanket rule would cut off all proxied traffic).
func ValidateHardDeny(r *rules.Rule) error {
	if r.Action != rules.Block {
		return errors.New("HARD DENY rules can only block")
	}
	if err := r.Validate(); err != nil {
		return err
	}
	h := strings.TrimSpace(r.Host)
	if (h == "" || h == "*") && strings.TrimSpace(r.Ports) == "" && strings.TrimSpace(r.App) == "" {
		return errors.New("a HARD DENY rule needs a host, port or application – it would block everything")
	}
	return nil
}

// Default returns secure defaults: loopback only, no upstream, allow by
// default (so the proxy is usable out of the box), logging off.
func Default() *Config {
	return &Config{
		Version:       2,
		Endpoints:     []Endpoint{{ID: "ep-default", Name: "Default", Listen: DefaultListen, Enabled: true, Profile: "Default"}},
		ActiveProfile: "Default",
		Profiles: []Profile{{
			Name:          "Default",
			DefaultPolicy: rules.Allow,
			Rules:         []rules.Rule{},
		}},
		Logging: Logging{Enabled: false, RetentionDays: 7, OmitHosts: false},
		UI:      UI{Theme: "dark", MinimizeToTray: true, Notifications: true, StartProxy: true},
	}
}

// Active returns a pointer to the active profile (creating one if needed).
func (c *Config) Active() *Profile {
	for i := range c.Profiles {
		if c.Profiles[i].Name == c.ActiveProfile {
			return &c.Profiles[i]
		}
	}
	if len(c.Profiles) == 0 {
		c.Profiles = append(c.Profiles, Profile{Name: "Default", DefaultPolicy: rules.Allow})
	}
	c.ActiveProfile = c.Profiles[0].Name
	return &c.Profiles[0]
}

// Profile returns the named profile or nil.
func (c *Config) Profile(name string) *Profile {
	for i := range c.Profiles {
		if c.Profiles[i].Name == name {
			return &c.Profiles[i]
		}
	}
	return nil
}

// Migrate upgrades older configs in place (pre-0.2 "listen" list → endpoints).
func (c *Config) Migrate() {
	if len(c.Endpoints) == 0 && len(c.Listen) > 0 {
		prof := c.Active().Name
		for i, l := range c.Listen {
			name := "Default"
			if i > 0 {
				name = fmt.Sprintf("Endpoint %d", i+1)
			}
			c.Endpoints = append(c.Endpoints, Endpoint{ID: NewID(), Name: name, Listen: strings.TrimSpace(l), Enabled: true, Profile: prof})
		}
	}
	c.Listen = nil
	for i := range c.Endpoints {
		if c.Endpoints[i].ID == "" {
			c.Endpoints[i].ID = NewID()
		}
	}
	if c.Version < 2 {
		c.Version = 2
	}
}

// ValidateListen checks one listen address.
func ValidateListen(l string, allowLAN bool) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(l))
	if err != nil || port == "" {
		return fmt.Errorf("invalid listen address %q (use host:port, e.g. 127.0.0.1:3686)", l)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port in %q", l)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("listen address must be an IP: %q", l)
	}
	if !ip.IsLoopback() && !allowLAN {
		return fmt.Errorf("%q is not a loopback address; enable 'Allow LAN' to expose the proxy to other devices", l)
	}
	return nil
}

// Validate checks the configuration for unsafe or invalid values.
func (c *Config) Validate() error {
	hids := map[string]bool{}
	for i := range c.HardDeny {
		r := &c.HardDeny[i]
		if r.ID == "" || hids[r.ID] {
			return errors.New("HARD DENY rule with a missing or duplicate id")
		}
		hids[r.ID] = true
		if err := ValidateHardDeny(r); err != nil {
			return fmt.Errorf("HARD DENY rule %s: %w", r.Host, err)
		}
	}
	if err := c.Ban.Validate(); err != nil {
		return err
	}
	ids, names, addrs := map[string]bool{}, map[string]bool{}, map[string]string{}
	for _, e := range c.Endpoints {
		if e.ID == "" || ids[e.ID] {
			return fmt.Errorf("endpoint %q has a missing or duplicate id", e.Name)
		}
		ids[e.ID] = true
		n := strings.TrimSpace(e.Name)
		if n == "" {
			return errors.New("endpoint name cannot be empty")
		}
		if names[strings.ToLower(n)] {
			return fmt.Errorf("endpoint name %q is used twice", n)
		}
		names[strings.ToLower(n)] = true
		if err := ValidateListen(e.Listen, c.AllowLAN); err != nil {
			return fmt.Errorf("endpoint %q: %w", n, err)
		}
		if other, dup := addrs[normListen(e.Listen)]; dup {
			return fmt.Errorf("endpoints %q and %q use the same address %s", other, n, e.Listen)
		}
		addrs[normListen(e.Listen)] = n
		if c.Profile(e.Profile) == nil {
			return fmt.Errorf("endpoint %q uses unknown profile %q", n, e.Profile)
		}
	}
	lids := map[string]bool{}
	for _, l := range c.Lists {
		if !listIDRe.MatchString(l.ID) || lids[l.ID] {
			return fmt.Errorf("blocklist %q has an invalid or duplicate id", l.Name)
		}
		lids[l.ID] = true
		if strings.TrimSpace(l.Name) == "" {
			return errors.New("blocklist name cannot be empty")
		}
		if l.URL != "" {
			u, err := url.Parse(l.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
				return fmt.Errorf("blocklist %q: URL must be https://… without credentials", l.Name)
			}
		}
	}
	pnames := map[string]bool{}
	for _, p := range c.Profiles {
		if strings.TrimSpace(p.Name) == "" {
			return errors.New("profile name cannot be empty")
		}
		if pnames[p.Name] {
			return fmt.Errorf("profile name %q is used twice", p.Name)
		}
		pnames[p.Name] = true
		switch p.LogMode {
		case "", "blocked", "off":
		default:
			return fmt.Errorf("profile %q: invalid log mode %q", p.Name, p.LogMode)
		}
		if err := p.DNS.Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
		if err := p.Guard.Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
		for _, id := range p.Lists {
			if !lids[id] {
				return fmt.Errorf("profile %q uses unknown blocklist %q", p.Name, id)
			}
		}
		switch p.Upstream.Type {
		case "", "none":
		case "http", "socks5":
			if _, _, err := net.SplitHostPort(p.Upstream.Address); err != nil {
				return fmt.Errorf("profile %q: invalid upstream address %q", p.Name, p.Upstream.Address)
			}
		default:
			return fmt.Errorf("profile %q: unknown upstream type %q", p.Name, p.Upstream.Type)
		}
		if p.KillSwitch.Enabled && strings.TrimSpace(p.KillSwitch.Adapter) == "" {
			return fmt.Errorf("profile %q: kill switch needs an adapter", p.Name)
		}
		for i := range p.Rules {
			if err := p.Rules[i].Validate(); err != nil {
				return fmt.Errorf("profile %q rule %d: %w", p.Name, i+1, err)
			}
		}
	}
	return nil
}

// Protector encrypts secrets at rest (DPAPI on Windows). Nil = plain text.
type Protector interface {
	Protect(plain string) (string, error)
	Unprotect(stored string) (string, error)
}

// Store manages the config file. Safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	cfg  *Config
	prot Protector
}

// Dir returns the CLUCKIFY data directory.
func Dir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = "."
	}
	return filepath.Join(base, "Cluckify")
}

// Open loads the config at path, or creates defaults if it does not exist.
func Open(path string, prot Protector) (*Store, error) {
	s := &Store{path: path, prot: prot}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.cfg = Default()
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	c.Endpoints = nil // taken from the file, or migrated from the legacy "listen" list
	if err := json.Unmarshal(b, c); err != nil {
		// Never silently discard a broken config: keep a backup and start safe.
		_ = os.WriteFile(path+".broken-"+time.Now().Format("20060102-150405"), b, 0o600)
		s.cfg = Default()
		return s, fmt.Errorf("config was unreadable and has been reset (backup kept): %w", err)
	}
	for i := range c.Profiles {
		c.Profiles[i].Upstream.Password = s.unprotect(c.Profiles[i].Upstream.Password)
	}
	c.Active()
	c.Migrate()
	s.cfg = c
	return s, nil
}

func normListen(l string) string {
	h, p, err := net.SplitHostPort(strings.TrimSpace(l))
	if err != nil {
		return strings.TrimSpace(l)
	}
	if ip := net.ParseIP(h); ip != nil {
		h = ip.String()
	}
	return net.JoinHostPort(h, p)
}

// Endpoint returns the endpoint with the given id, or nil.
func (c *Config) Endpoint(id string) *Endpoint {
	for i := range c.Endpoints {
		if c.Endpoints[i].ID == id {
			return &c.Endpoints[i]
		}
	}
	return nil
}

// ProfileInUse lists the endpoints that use a profile.
func (c *Config) ProfileInUse(name string) []string {
	var out []string
	for _, e := range c.Endpoints {
		if e.Profile == name {
			out = append(out, e.Name)
		}
	}
	return out
}

// RenameProfile renames a profile and every endpoint reference to it.
func (c *Config) RenameProfile(old, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("profile name cannot be empty")
	}
	if name == old {
		return nil
	}
	if c.Profile(name) != nil {
		return fmt.Errorf("a profile named %q already exists", name)
	}
	p := c.Profile(old)
	if p == nil {
		return fmt.Errorf("unknown profile %q", old)
	}
	p.Name = name
	for i := range c.Endpoints {
		if c.Endpoints[i].Profile == old {
			c.Endpoints[i].Profile = name
		}
	}
	if c.ActiveProfile == old {
		c.ActiveProfile = name
	}
	return nil
}

// DeleteProfile removes a profile that no endpoint uses.
func (c *Config) DeleteProfile(name string) error {
	if users := c.ProfileInUse(name); len(users) > 0 {
		return fmt.Errorf("profile %q is used by endpoint(s): %s", name, strings.Join(users, ", "))
	}
	if len(c.Profiles) <= 1 {
		return errors.New("at least one profile is required")
	}
	out := c.Profiles[:0:0]
	for _, p := range c.Profiles {
		if p.Name != name {
			out = append(out, p)
		}
	}
	c.Profiles = out
	if c.ActiveProfile == name {
		c.ActiveProfile = out[0].Name
	}
	return nil
}

// CloneProfile copies a profile, rules included, under a unique name.
func (c *Config) CloneProfile(name string) (string, error) {
	src := c.Profile(name)
	if src == nil {
		return "", fmt.Errorf("unknown profile %q", name)
	}
	cp := *src
	cp.Lists = append([]string(nil), src.Lists...)
	cp.Rules = make([]rules.Rule, len(src.Rules))
	for i, r := range src.Rules {
		r.ID = NewID()
		cp.Rules[i] = r
	}
	cp.Name = c.uniqueProfileName(src.Name + " copy")
	c.Profiles = append(c.Profiles, cp)
	return cp.Name, nil
}

func (c *Config) uniqueProfileName(base string) string {
	n := base
	for i := 2; c.Profile(n) != nil; i++ {
		n = fmt.Sprintf("%s %d", base, i)
	}
	return n
}

func (c *Config) uniqueEndpointName(base string) string {
	used := map[string]bool{}
	for _, e := range c.Endpoints {
		used[strings.ToLower(e.Name)] = true
	}
	n := base
	for i := 2; used[strings.ToLower(n)]; i++ {
		n = fmt.Sprintf("%s %d", base, i)
	}
	return n
}

// NextFreeListen returns the first unused loopback port at or after 3686.
func (c *Config) NextFreeListen() string {
	used := map[string]bool{}
	for _, e := range c.Endpoints {
		used[normListen(e.Listen)] = true
	}
	for p := 3686; p < 65535; p++ {
		l := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
		if !used[l] {
			return l
		}
	}
	return DefaultListen
}

// AddEndpoint creates a new endpoint on the next free loopback port with its
// own fresh profile, so it is independent of every other endpoint.
func (c *Config) AddEndpoint(name string) *Endpoint {
	pname := c.uniqueProfileName(strings.TrimSpace(name))
	if pname == "" {
		pname = c.uniqueProfileName("Profile")
	}
	c.Profiles = append(c.Profiles, Profile{Name: pname, DefaultPolicy: rules.Allow, Rules: []rules.Rule{}})
	e := Endpoint{ID: NewID(), Name: c.uniqueEndpointName(name), Listen: c.NextFreeListen(), Enabled: true, Profile: pname}
	c.Endpoints = append(c.Endpoints, e)
	return &c.Endpoints[len(c.Endpoints)-1]
}

// CloneEndpoint copies an endpoint AND its profile, so the clone has fully
// independent settings, and gives it the next free port.
func (c *Config) CloneEndpoint(id string) (*Endpoint, error) {
	src := c.Endpoint(id)
	if src == nil {
		return nil, errors.New("unknown endpoint")
	}
	srcCopy := *src
	pname, err := c.CloneProfile(srcCopy.Profile)
	if err != nil {
		return nil, err
	}
	e := Endpoint{ID: NewID(), Name: c.uniqueEndpointName(srcCopy.Name + " copy"), Listen: c.NextFreeListen(), Enabled: srcCopy.Enabled, Profile: pname}
	c.Endpoints = append(c.Endpoints, e)
	return &c.Endpoints[len(c.Endpoints)-1], nil
}

// DeleteEndpoint removes an endpoint. Its profile is kept (it may be reused).
func (c *Config) DeleteEndpoint(id string) {
	out := c.Endpoints[:0:0]
	for _, e := range c.Endpoints {
		if e.ID != id {
			out = append(out, e)
		}
	}
	c.Endpoints = out
}

func (s *Store) unprotect(v string) string {
	if v == "" || s.prot == nil {
		return v
	}
	if p, err := s.prot.Unprotect(v); err == nil {
		return p
	}
	return ""
}

// Get returns a deep copy of the current config.
func (s *Store) Get() *Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.cfg)
}

// Update validates and saves a new config.
func (s *Store) Update(c *Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cfg
	s.cfg = clone(c)
	if err := s.saveLocked(); err != nil {
		s.cfg = old
		return err
	}
	return nil
}

// Path returns the file path.
func (s *Store) Path() string { return s.path }

func (s *Store) saveLocked() error {
	out := clone(s.cfg)
	for i := range out.Profiles {
		if pw := out.Profiles[i].Upstream.Password; pw != "" && s.prot != nil {
			enc, err := s.prot.Protect(pw)
			if err != nil {
				return fmt.Errorf("could not protect password: %w", err)
			}
			out.Profiles[i].Upstream.Password = enc
		}
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	// Atomic replace: write temp file, then rename.
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func clone(c *Config) *Config {
	b, _ := json.Marshal(c)
	out := &Config{}
	_ = json.Unmarshal(b, out)
	return out
}

// ExportProfile writes a profile to a JSON file. Passwords are never exported.
func ExportProfile(p Profile, path string) error {
	p.Upstream.Password = ""
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// ImportProfile reads and validates a profile from a JSON file.
func ImportProfile(path string) (Profile, error) {
	var p Profile
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if len(b) > 8<<20 {
		return p, errors.New("profile file too large")
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("not a CLUCKIFY profile: %w", err)
	}
	if strings.TrimSpace(p.Name) == "" {
		p.Name = "Imported"
	}
	p.Upstream.Password = ""
	for i := range p.Rules {
		if p.Rules[i].ID == "" {
			p.Rules[i].ID = NewID()
		}
		if err := p.Rules[i].Validate(); err != nil {
			return p, fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	if p.DefaultPolicy != rules.Block {
		p.DefaultPolicy = rules.Allow
	}
	return p, nil
}

// NewID returns a short random identifier.
func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddHardDeny adds a HARD DENY rule (always enabled, action block). An
// identical existing rule is reused. Returns the rule's id.
func (c *Config) AddHardDeny(r rules.Rule) (string, error) {
	r.Action = rules.Block
	r.Enabled = true
	r.Expires = nil
	if err := ValidateHardDeny(&r); err != nil {
		return "", err
	}
	for _, x := range c.HardDeny {
		if strings.EqualFold(x.Host, r.Host) && x.Ports == r.Ports && strings.EqualFold(x.App, r.App) {
			return x.ID, nil
		}
	}
	r.ID = NewID()
	c.HardDeny = append(c.HardDeny, r)
	return r.ID, nil
}

// ExportAll returns the whole configuration as JSON for "Export settings":
// profiles, ports, block lists (definitions, not their downloaded data),
// rules and remembered locks. Proxy passwords are never exported.
func (s *Store) ExportAll() ([]byte, error) {
	c := s.Get()
	for i := range c.Profiles {
		c.Profiles[i].Upstream.Password = ""
	}
	return json.MarshalIndent(c, "", "  ")
}

// ParseImport reads an exported configuration and checks it, without
// touching the current one. Passwords in the file are ignored.
func ParseImport(b []byte) (*Config, error) {
	c := Default()
	c.Endpoints = nil
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("not a CLUCKIFY settings file: %w", err)
	}
	for i := range c.Profiles {
		c.Profiles[i].Upstream.Password = ""
	}
	c.Active()
	c.Migrate()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// BackupCurrent copies the current config file next to itself before an
// import, so nothing is ever lost silently. Returns the backup path.
func (s *Store) BackupCurrent(tag string) (string, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return "", err
	}
	p := s.path + "." + tag + "-" + time.Now().Format("20060102-150405")
	return p, os.WriteFile(p, b, 0o600)
}
