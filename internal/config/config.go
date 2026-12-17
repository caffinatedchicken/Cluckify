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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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

// Profile is a named network profile (e.g. "Home", "Public Wi-Fi", "VPN").
type Profile struct {
	Name          string       `json:"name"`
	Upstream      Upstream     `json:"upstream"`
	BindAdapter   string       `json:"bindAdapter,omitempty"`
	KillSwitch    KillSwitch   `json:"killSwitch"`
	DefaultPolicy rules.Action `json:"defaultPolicy"`
	Rules         []rules.Rule `json:"rules"`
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
	Notifications  bool   `json:"notifications"`
	StartProxy     bool   `json:"startProxy"`
}

// Config is the whole settings file.
type Config struct {
	Version       int       `json:"version"`
	Listen        []string  `json:"listen"`
	AllowLAN      bool      `json:"allowLAN"`
	ActiveProfile string    `json:"activeProfile"`
	Profiles      []Profile `json:"profiles"`
	Logging       Logging   `json:"logging"`
	UI            UI        `json:"ui"`
}

// Default returns secure defaults: loopback only, no upstream, allow by
// default (so the proxy is usable out of the box), logging off.
func Default() *Config {
	return &Config{
		Version:       1,
		Listen:        []string{DefaultListen},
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

// Validate checks the configuration for unsafe or invalid values.
func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("at least one listen address is required")
	}
	for _, l := range c.Listen {
		host, port, err := net.SplitHostPort(strings.TrimSpace(l))
		if err != nil || port == "" {
			return fmt.Errorf("invalid listen address %q (use host:port)", l)
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("listen address must be an IP: %q", l)
		}
		if !ip.IsLoopback() && !c.AllowLAN {
			return fmt.Errorf("%q is not a loopback address; enable 'Allow LAN' to expose the proxy to other devices", l)
		}
	}
	for _, p := range c.Profiles {
		if strings.TrimSpace(p.Name) == "" {
			return errors.New("profile name cannot be empty")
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
	s.cfg = c
	return s, nil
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
