// Package learn is the LEARNING mode recorder: it collects connections that
// no rule or list decided (only the profile's default policy did), so the
// user can approve them once, for the session or permanently. It never
// creates rules by itself.
package learn

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/rules"
)

// Item is one observed (profile, program, host, port) combination.
type Item struct {
	Profile string
	App     string
	Host    string
	Port    int
	Count   int
	First   time.Time
	Last    time.Time
	Blocked bool // the default policy blocked it (LOCKDOWN)
}

// Key identifies an item.
func (i Item) Key() string { return key(i.Profile, i.App, i.Host, i.Port) }

func key(profile, app, host string, port int) string {
	return profile + "\x00" + strings.ToLower(app) + "\x00" + strings.ToLower(host) + "\x00" + itoa(port)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 && i > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// MaxItems bounds memory use; the least recently seen items are dropped.
const MaxItems = 1000

// Recorder is safe for concurrent use.
type Recorder struct {
	mu    sync.Mutex
	items map[string]*Item
	gen   uint64
	// Now is replaceable in tests.
	Now func() time.Time
	// OnNew is called (outside the lock) when a new blocked item appears.
	OnNew func(Item)
}

// New returns an empty recorder.
func New() *Recorder { return &Recorder{items: map[string]*Item{}, Now: time.Now} }

// Observe records one connection decided only by the default policy.
func (r *Recorder) Observe(profile, app, host string, port int, blocked bool) {
	k := key(profile, app, host, port)
	r.mu.Lock()
	now := r.Now()
	it := r.items[k]
	isNew := it == nil
	if isNew {
		if len(r.items) >= MaxItems {
			r.evictOldest()
		}
		it = &Item{Profile: profile, App: app, Host: host, Port: port, First: now}
		r.items[k] = it
	}
	it.Count++
	it.Last = now
	it.Blocked = blocked
	r.gen++
	cb := r.OnNew
	cp := *it
	r.mu.Unlock()
	if isNew && blocked && cb != nil {
		cb(cp)
	}
}

func (r *Recorder) evictOldest() {
	var ok string
	var t time.Time
	for k, it := range r.items {
		if ok == "" || it.Last.Before(t) {
			ok, t = k, it.Last
		}
	}
	delete(r.items, ok)
}

// List returns the items, blocked first, then most recent first.
func (r *Recorder) List() []Item {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Item, 0, len(r.items))
	for _, it := range r.items {
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blocked != out[j].Blocked {
			return out[i].Blocked
		}
		return out[i].Last.After(out[j].Last)
	})
	return out
}

// Gen changes whenever the list changes (for cheap UI refresh).
func (r *Recorder) Gen() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen
}

// Remove drops an item (after it was approved, denied or ignored).
func (r *Recorder) Remove(it Item) {
	r.mu.Lock()
	delete(r.items, it.Key())
	r.gen++
	r.mu.Unlock()
}

// Clear drops all items, or those of one profile if profile != "".
func (r *Recorder) Clear(profile string) {
	r.mu.Lock()
	for k, it := range r.items {
		if profile == "" || it.Profile == profile {
			delete(r.items, k)
		}
	}
	r.gen++
	r.mu.Unlock()
}

// relays forward traffic for other programs; the program name says nothing
// about the real client, so rules created from their items omit it.
var relays = map[string]bool{"proxifier.exe": true}

// RuleFor builds a rule for an item: same host and port, and the program
// unless it is a relay such as Proxifier.
func RuleFor(it Item, action rules.Action) rules.Rule {
	r := rules.Rule{Action: action, Enabled: true, Host: it.Host, Ports: itoa(it.Port), Note: "LEARNING"}
	if it.App != "" && !relays[strings.ToLower(it.App)] {
		r.App = it.App
	}
	return r
}
