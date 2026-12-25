package filter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

// KeepVersions is how many versions of each list are kept for rollback.
const KeepVersions = 3

// Version is one stored copy of a list.
type Version struct {
	File    string    `json:"file"`
	SHA256  string    `json:"sha256"`
	Entries int       `json:"entries"`
	Bytes   int       `json:"bytes"`
	Fetched time.Time `json:"fetched"`
	Source  string    `json:"source"` // URL or "file:<name>"
	// Checked is the last time an update found this exact content again
	// (the list was already the newest); zero if never re-checked.
	Checked time.Time `json:"checked,omitempty"`
	// Unchanged is set on the value an update returns when the downloaded
	// content equals the version in use – nothing new was stored.
	Unchanged bool `json:"-"`
}

// Meta is the per-list index; Versions[Current] is in use.
type Meta struct {
	Versions []Version `json:"versions"`
	Current  int       `json:"current"`
}

// CurrentVersion returns the version in use, or nil.
func (m *Meta) CurrentVersion() *Version {
	if m == nil || m.Current < 0 || m.Current >= len(m.Versions) {
		return nil
	}
	return &m.Versions[m.Current]
}

// Manager stores lists under dir/<id>/ and keeps loaded sets in memory.
type Manager struct {
	dir    string
	client *http.Client

	mu   sync.Mutex
	sets map[string]*Set
	meta map[string]*Meta
	errs map[string]error // last load failure per list
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// NewManager creates a manager. client may be nil (a safe default is used).
func NewManager(dir string, client *http.Client) *Manager {
	if client == nil {
		client = &http.Client{
			Timeout: 2 * time.Minute,
			Transport: &http.Transport{
				Proxy:               nil, // never through a system proxy implicitly
				ForceAttemptHTTP2:   true,
				TLSHandshakeTimeout: 15 * time.Second,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return errors.New("redirect to non-HTTPS URL refused")
				}
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				return nil
			},
		}
	}
	return &Manager{dir: dir, client: client, sets: map[string]*Set{}, meta: map[string]*Meta{}}
}

func (m *Manager) listDir(id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", fmt.Errorf("invalid list id %q", id)
	}
	return filepath.Join(m.dir, id), nil
}

// Info returns a copy of the list's metadata (nil if never downloaded).
func (m *Manager) Info(id string) *Meta {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mt, ok := m.meta[id]; ok {
		cp := *mt
		cp.Versions = append([]Version(nil), mt.Versions...)
		return &cp
	}
	mt, err := m.readMeta(id)
	if err != nil {
		return nil
	}
	m.meta[id] = mt
	cp := *mt
	cp.Versions = append([]Version(nil), mt.Versions...)
	return &cp
}

// Get returns the loaded set for id, loading the current version from disk
// on first use. Returns nil if the list has no stored version.
func (m *Manager) Get(id string) *Set {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sets[id]; ok {
		return s
	}
	s, err := m.loadLocked(id)
	if err != nil {
		if m.errs == nil {
			m.errs = map[string]error{}
		}
		m.errs[id] = err
		return nil
	}
	delete(m.errs, id)
	return s
}

// LoadError returns why the last Get(id) returned nil (nil if it did not).
func (m *Manager) LoadError(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.errs[id]
}

func (m *Manager) readMeta(id string) (*Meta, error) {
	d, err := m.listDir(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(d, "meta.json"))
	if err != nil {
		return nil, err
	}
	var mt Meta
	if err := json.Unmarshal(b, &mt); err != nil {
		return nil, err
	}
	return &mt, nil
}

func (m *Manager) writeMeta(id string, mt *Meta) error {
	d, _ := m.listDir(id)
	b, _ := json.MarshalIndent(mt, "", "  ")
	tmp := filepath.Join(d, "meta.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d, "meta.json"))
}

func (m *Manager) loadLocked(id string) (*Set, error) {
	mt, err := m.readMeta(id)
	if err != nil {
		return nil, err
	}
	m.meta[id] = mt
	v := mt.CurrentVersion()
	if v == nil {
		return nil, errors.New("no current version")
	}
	d, _ := m.listDir(id)
	data, err := os.ReadFile(filepath.Join(d, filepath.Base(v.File)))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != v.SHA256 {
		return nil, fmt.Errorf("stored list %s failed its integrity check", id)
	}
	s, _, err := Parse(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	m.sets[id] = s
	return s, nil
}

// Update downloads rawURL (HTTPS only), validates it and stores it as the
// new current version. The previous versions stay available for rollback.
func (m *Manager) Update(ctx context.Context, id, rawURL string) (*Version, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("list URL must be https://… without credentials: %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CLUCKIFY blocklist updater")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("list is larger than %d MB", MaxBytes>>20)
	}
	return m.store(id, data, u.String())
}

// ImportFile stores a local list file as the new current version.
func (m *Manager) ImportFile(id, path string) (*Version, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("list is larger than %d MB", MaxBytes>>20)
	}
	return m.store(id, data, "file:"+filepath.Base(path))
}

func (m *Manager) store(id string, data []byte, source string) (*Version, error) {
	set, st, err := Parse(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	d, err := m.listDir(id)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	now := time.Now().UTC()
	// Same content as the version in use: keep the rollback versions, only
	// note that the list was checked (owner's test 2026-12-23: three clicks
	// on an unchanged list left three equal copies and no way back).
	m.mu.Lock()
	if mt, err := m.readMeta(id); err == nil {
		if cur := mt.CurrentVersion(); cur != nil && cur.SHA256 == hex.EncodeToString(sum[:]) {
			cur.Checked = now
			if err := m.writeMeta(id, mt); err != nil {
				m.mu.Unlock()
				return nil, err
			}
			m.meta[id] = mt
			v := *cur
			v.Unchanged = true
			m.mu.Unlock()
			return &v, nil
		}
	}
	m.mu.Unlock()
	name := fmt.Sprintf("v-%s-%s.txt", now.Format("20060102-150405.000"), hex.EncodeToString(sum[:4]))
	for i := 2; ; i++ { // never overwrite a stored version
		if _, err := os.Stat(filepath.Join(d, name)); errors.Is(err, os.ErrNotExist) {
			break
		}
		name = fmt.Sprintf("v-%s-%s-%d.txt", now.Format("20060102-150405.000"), hex.EncodeToString(sum[:4]), i)
	}
	if err := os.WriteFile(filepath.Join(d, name), data, 0o600); err != nil {
		return nil, err
	}
	v := Version{File: name, SHA256: hex.EncodeToString(sum[:]), Entries: st.Entries, Bytes: len(data), Fetched: now, Source: source}

	m.mu.Lock()
	defer m.mu.Unlock()
	mt, err := m.readMeta(id)
	if err != nil {
		mt = &Meta{}
	}
	mt.Versions = append([]Version{v}, mt.Versions...)
	mt.Current = 0
	var drop []Version
	if len(mt.Versions) > KeepVersions {
		drop = mt.Versions[KeepVersions:]
		mt.Versions = mt.Versions[:KeepVersions]
	}
	if err := m.writeMeta(id, mt); err != nil {
		return nil, err
	}
	for _, old := range drop {
		os.Remove(filepath.Join(d, filepath.Base(old.File)))
	}
	m.meta[id] = mt
	m.sets[id] = set
	return &v, nil
}

// Rollback switches to the next older stored version.
func (m *Manager) Rollback(id string) (*Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mt, err := m.readMeta(id)
	if err != nil {
		return nil, errors.New("list has no stored versions")
	}
	if mt.Current+1 >= len(mt.Versions) {
		return nil, errors.New("no older version to roll back to")
	}
	prev := mt.Current
	mt.Current++
	if err := m.writeMeta(id, mt); err != nil {
		return nil, err
	}
	if _, err := m.loadLocked(id); err != nil {
		mt.Current = prev
		m.writeMeta(id, mt)
		m.loadLocked(id)
		return nil, err
	}
	v := mt.Versions[mt.Current]
	return &v, nil
}

// Remove deletes all stored versions of a list.
func (m *Manager) Remove(id string) error {
	d, err := m.listDir(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.sets, id)
	delete(m.meta, id)
	m.mu.Unlock()
	return os.RemoveAll(d)
}

// Loaded lists ids with a set in memory (for diagnostics).
func (m *Manager) Loaded() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for id := range m.sets {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
