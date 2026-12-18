// Package appblock lets the unprivileged proxy honour the programs that the
// CLUCKIFY service has blocked (WFP stage C/D).
//
// Why: measured on Windows (2026-12-18), a WFP program block stops direct
// connections, but with ProtonVPN connected the blocked program could still
// reach CLUCKIFY's proxy over loopback, and the proxy then connected out on
// its behalf. The proxy must therefore refuse blocked programs itself,
// whatever other software does with loopback.
//
// The list comes from the service journal (%ProgramData%\CLUCKIFY\
// wfp-journal.json): users may read it, only SYSTEM/Administrators may
// write it. It is re-read when its size or modification time changes, at
// most once per second. Standard library only (Cluckify.exe links no WFP
// code).
package appblock

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// JournalName is the service journal's file name (see package canary).
const JournalName = "wfp-journal.json"

// List is the set of blocked program paths.
type List struct {
	path string

	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	size    int64
	set     map[string]string // lower-case path → path (blocked programs)
	bound   map[string]string // lower-case path → endpoint (proxy bindings)
	all     []string          // every program path with a rule (blocks and bindings)
	strict  bool              // blocks are Strict Lockdown (persist without the service)
	now     func() time.Time
}

// New watches the journal at path ("" = none: nothing is blocked).
func New(path string) *List { return &List{path: path, now: time.Now} }

type journal struct {
	Apps []struct {
		Path     string `json:"path"`
		Kind     string `json:"kind"`
		Endpoint string `json:"endpoint"`
	} `json:"apps"`
	AppMode string `json:"appMode"`
}

func (l *List) refreshLocked() {
	now := l.now()
	if l.path == "" || now.Sub(l.checked) < time.Second && l.set != nil {
		return
	}
	l.checked = now
	st, err := os.Stat(l.path)
	if err != nil {
		l.set, l.bound, l.all, l.mod, l.size, l.strict = map[string]string{}, map[string]string{}, nil, time.Time{}, 0, false
		return
	}
	if l.set != nil && st.ModTime().Equal(l.mod) && st.Size() == l.size {
		return
	}
	b, err := os.ReadFile(l.path)
	if err != nil {
		return // keep the last known list
	}
	var j journal
	if json.Unmarshal(b, &j) != nil {
		return // keep the last known list (the service reports a corrupt journal)
	}
	set, bound := map[string]string{}, map[string]string{}
	var all []string
	for _, a := range j.Apps {
		if a.Path != "" {
			all = append(all, a.Path)
		}
		switch {
		case a.Path == "":
		case a.Kind == "proxy":
			bound[strings.ToLower(a.Path)] = a.Endpoint
		default:
			set[strings.ToLower(a.Path)] = a.Path
		}
	}
	sort.Strings(all)
	l.set, l.bound, l.all, l.mod, l.size, l.strict = set, bound, all, st.ModTime(), st.Size(), j.AppMode == "strict"
}

// Strict reports whether the blocks are Strict Lockdown blocks: Windows
// keeps enforcing them while the service is stopped, so a stopped service
// does not mean the programs got network access again.
func (l *List) Strict() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	return l.strict
}

// Blocked reports whether exePath (the client's full image path) is blocked.
func (l *List) Blocked(exePath string) bool {
	if l == nil || exePath == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	_, ok := l.set[strings.ToLower(exePath)]
	return ok
}

// Count returns how many programs are blocked.
func (l *List) Count() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	return len(l.set)
}

// Paths returns every program path with a rule – blocked or bound (sorted).
func (l *List) Paths() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	return append([]string(nil), l.all...)
}

// BoundTo returns the CLUCKIFY endpoint a program is bound to (stage E),
// or "" if it is not bound.
func (l *List) BoundTo(exePath string) string {
	if l == nil || exePath == "" {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	return l.bound[strings.ToLower(exePath)]
}

// Bindings returns program path → endpoint for all proxy bindings.
func (l *List) Bindings() map[string]string {
	out := map[string]string{}
	if l == nil {
		return out
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	for k, v := range l.bound {
		out[k] = v
	}
	return out
}
