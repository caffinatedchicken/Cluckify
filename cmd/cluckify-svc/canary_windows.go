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

// lock takes the journal lock shared with cluckify-recover.
func (c *canaryMgr) lock() (func(), error) {
	if c.jPath == "" {
		return nil, errors.New("no data directory")
	}
	return canary.LockJournal(filepath.Dir(c.jPath), 30*time.Second)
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

func (c *canaryMgr) save() error {
	if c.jPath == "" {
		return errors.New("no data directory")
	}
	if err := c.j.Save(c.jPath); err != nil {
		c.log.printf("canary: save journal: %v", err)
		return err
	}
	return nil
}

// start runs the start-up check (crash/restart/reboot) and writes the
// running marker.
func (c *canaryMgr) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, lerr := c.lock()
	if lerr != nil {
		// Never act without the lock: recovery may be in progress.
		c.log.printf("canary: start check skipped – %v", lerr)
		return
	}
	defer unlock()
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
	if unlock, err := c.lock(); err == nil {
		defer unlock()
	} else {
		// Without the lock only the session is closed; the journal is left
		// as it is (the next start then reports an unclean end).
		c.log.printf("canary: stop – %v", err)
		if c.safe != nil {
			c.safe.Close()
			c.safe = nil
		}
		return
	}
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
	unlock, err := c.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c.reload()
	if c.err != nil {
		return fmt.Errorf("journal unusable: %w", c.err)
	}
	path, appID, err := wfpwrite.CanaryAppID(c.install, c.exe)
	if err != nil {
		return err
	}
	var raw *wfpread.Raw
	raw, err = wfpread.Read()
	if err != nil {
		return err
	}
	live := wfpwrite.Owned(raw)
	// Only one mode at a time, and never on top of foreign-looking objects.
	if probs := canary.ScopeProblems(live, appID); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	// No direct Safe ↔ Strict switching (see canary.CheckTransition): the
	// current policy is never dropped before the new one is in place.
	if err := canary.CheckTransition(c.safe != nil, len(live), mode); err != nil {
		return err
	}
	switch mode {
	case canary.ModeSafe:
		ss, err := wfpwrite.ApplySafe(appID)
		if err != nil {
			return err // one transaction: nothing was added
		}
		c.safe = ss
	case canary.ModeStrict:
		// Strict → Strict replaces in one transaction; on failure the old
		// objects stay.
		if err := wfpwrite.ApplyStrict(appID); err != nil {
			return err
		}
	}
	c.j.Mode, c.j.AppPath, c.j.AppID, c.j.Applied = mode, path, appID, time.Now().UTC()
	c.j.LastEvent = fmt.Sprintf("canary applied under %s", mode)
	c.log.printf("canary: applied %s for %s", mode, appID)
	if err := c.save(); err != nil {
		return fmt.Errorf("canary applied, but the journal could not be written (%v) – status and audit will report the filters as unexpected; remove the canary", err)
	}
	return nil
}

// remove uses the same procedure as cluckify-recover (canary.Recover): the
// unlock is recorded before anything is deleted, and only a fully verified
// result counts as success.
func (c *canaryMgr) remove() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := c.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if c.safe != nil {
		c.safe.Close() // Safe Recovery objects disappear with the session
		c.safe = nil
	}
	r := canary.Recover(canary.FileStore{Path: c.jPath}, wfpwrite.Live{}, false, time.Now(), "cluckify-svc canary remove")
	for _, l := range r.Lines {
		c.log.printf("canary remove: %s", l)
	}
	c.reload()
	if r.Code != canary.RecoverOK {
		return errors.New(strings.Join(r.Lines, " "))
	}
	return nil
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
