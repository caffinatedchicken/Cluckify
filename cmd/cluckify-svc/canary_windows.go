//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"github.com/caffinatedchicken/Cluckify/internal/wfpwrite"
)

// canaryMgr owns the stage-B canary rule set: the Safe Recovery dynamic
// session (which lives exactly as long as this process) and the journal.
type canaryMgr struct {
	log *logger

	mu      sync.Mutex
	safe    *wfpwrite.SafeSession
	j       *canary.Journal
	jPath   string
	install string // directory the service runs from (protected)
	exe     string // this executable – reference file for the app-ID check
	err     error  // journal could not be used
}

func newCanaryMgr(l *logger) *canaryMgr {
	c := &canaryMgr{log: l, j: &canary.Journal{}}
	exe, err := os.Executable()
	if err != nil {
		c.err = err
		return c
	}
	c.exe = exe
	c.install = filepath.Dir(exe)
	dir, err := dataDir()
	if err != nil {
		c.err = err
		return c
	}
	c.jPath = filepath.Join(dir, canary.JournalName)
	j, err := canary.LoadJournal(c.jPath)
	if err != nil {
		// Never act on a journal we cannot trust; report it.
		c.err = err
		l.printf("canary: %v – no automatic action taken", err)
		return c
	}
	c.j = j
	return c
}

// reload re-reads the journal from disk. Called at the start of every
// operation: cluckify-recover may have changed it (emergency removal) and its
// decision must never be overwritten by a stale in-memory copy.
func (c *canaryMgr) reload() {
	if c.jPath == "" {
		return
	}
	j, err := canary.LoadJournal(c.jPath)
	if err != nil {
		c.err = err
		return
	}
	c.j, c.err = j, nil
}

func (c *canaryMgr) save() {
	if c.jPath == "" {
		return
	}
	if err := c.j.Save(c.jPath); err != nil {
		c.log.printf("canary: save journal: %v", err)
	}
}

// start runs the start-up check (crash/restart/reboot) and writes the
// running marker.
func (c *canaryMgr) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	if c.err != nil {
		return
	}
	raw, err := wfpread.Read()
	if err != nil {
		c.log.printf("canary: start check: %v", err)
		c.j.LastEvent = "start check failed: " + err.Error()
		c.j.Running = true
		c.save()
		return
	}
	act, msg := canary.OnStart(c.j, wfpwrite.Owned(raw), time.Now().UTC())
	if msg != "" {
		c.log.printf("canary: %s", msg)
	}
	if act == canary.StartRepair {
		_, appID, err := wfpwrite.CanaryAppID(c.install, c.exe)
		switch {
		case err != nil:
			c.j.LastEvent = "repair refused: " + err.Error()
		case !strings.EqualFold(appID, c.j.AppID):
			c.j.LastEvent = "repair refused: canary app ID changed since it was applied"
		default:
			if err := wfpwrite.ApplyStrict(appID); err != nil {
				c.j.LastEvent = "repair FAILED: " + err.Error()
			} else {
				c.j.LastEvent = msg + " – repaired at " + time.Now().UTC().Format(time.RFC3339)
			}
		}
		c.log.printf("canary: %s", c.j.LastEvent)
	}
	c.save()
}

// stop is called on a clean service stop. Safe Recovery objects disappear
// with our dynamic session; the journal keeps the mode so the next start
// reports the loss instead of hiding it.
func (c *canaryMgr) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	if c.safe != nil {
		c.safe.Close()
		c.safe = nil
	}
	if c.err == nil {
		c.j.Running = false
		c.save()
	}
}

func (c *canaryMgr) apply(mode canary.Mode) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	if c.err != nil {
		return fmt.Errorf("journal unusable: %w", c.err)
	}
	path, appID, err := wfpwrite.CanaryAppID(c.install, c.exe)
	if err != nil {
		return err
	}
	raw, err := wfpread.Read()
	if err != nil {
		return err
	}
	live := wfpwrite.Owned(raw)
	// Only one mode at a time, and never on top of foreign-looking objects.
	if probs := canary.ScopeProblems(live, appID); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	switch mode {
	case canary.ModeSafe:
		if c.safe != nil {
			return errors.New("Safe Recovery canary is already active")
		}
		if len(live) > 0 {
			return errors.New("Strict Lockdown canary objects exist – remove the canary first")
		}
		ss, err := wfpwrite.ApplySafe(appID)
		if err != nil {
			return err
		}
		c.safe = ss
	case canary.ModeStrict:
		if c.safe != nil {
			c.safe.Close() // remove Safe first (its objects share our keys)
			c.safe = nil
		}
		if err := wfpwrite.ApplyStrict(appID); err != nil {
			return err
		}
	default:
		return errors.New("unknown mode")
	}
	c.j.Mode, c.j.AppPath, c.j.AppID, c.j.Applied = mode, path, appID, time.Now().UTC()
	c.j.LastEvent = fmt.Sprintf("canary applied under %s", mode)
	c.save()
	c.log.printf("canary: applied %s for %s", mode, appID)
	return nil
}

func (c *canaryMgr) remove() ([]wfpwrite.Object, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	if c.safe != nil {
		c.safe.Close()
		c.safe = nil
	}
	done, err := wfpwrite.RemoveOwned()
	if err != nil {
		c.log.printf("canary: remove: %v", err)
		return nil, err
	}
	if c.err == nil {
		c.j.Mode, c.j.AppID, c.j.AppPath = canary.ModeNone, "", ""
		c.j.Lost, c.j.LostAt = "", time.Time{}
		c.j.LastEvent = fmt.Sprintf("canary removed (%d CLUCKIFY objects)", len(done))
		c.save()
	}
	c.log.printf("canary: removed %d CLUCKIFY objects", len(done))
	return done, nil
}

// status describes the canary for the protocol.
func (c *canaryMgr) status(raw *wfpread.Raw) *svcproto.CanaryStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	st := &svcproto.CanaryStatus{Path: canary.Path(c.install)}
	if _, err := os.Lstat(st.Path); err == nil {
		st.PathExists = true
	}
	if c.err != nil {
		st.Error = c.err.Error()
		return st
	}
	st.Mode, st.AppID, st.Applied = string(c.j.Mode), c.j.AppID, c.j.Applied
	st.Lost, st.LostAt, st.LastEvent = c.j.Lost, c.j.LostAt, c.j.LastEvent
	if raw == nil {
		return st
	}
	live := wfpwrite.Owned(raw)
	p := canary.Compare(c.j.Mode, live)
	st.Expected, st.Present, st.Disabled, st.Missing, st.Extra = p.Expected, p.Present, p.Disabled, p.Missing, p.Extra
	appID := c.j.AppID
	if appID == "" {
		appID, _ = wfpwrite.NTAppID(st.Path)
	}
	st.Scope = canary.ScopeProblems(live, appID)
	st.ScopeChecked = true
	return st
}
