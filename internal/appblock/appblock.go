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
	set     map[string]string // lower-case path → path
	strict  bool              // blocks are Strict Lockdown (persist without the service)
	now     func() time.Time
}

// New watches the journal at path ("" = none: nothing is blocked).
func New(path string) *List { return &List{path: path, now: time.Now} }

type journal struct {
	Apps []struct {
		Path string `json:"path"`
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
		l.set, l.mod, l.size, l.strict = map[string]string{}, time.Time{}, 0, false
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
	set := map[string]string{}
	for _, a := range j.Apps {
		if a.Path != "" {
			set[strings.ToLower(a.Path)] = a.Path
		}
	}
	l.set, l.mod, l.size, l.strict = set, st.ModTime(), st.Size(), j.AppMode == "strict"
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

// Paths returns the blocked program paths (sorted).
func (l *List) Paths() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refreshLocked()
	out := make([]string, 0, len(l.set))
	for _, p := range l.set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
