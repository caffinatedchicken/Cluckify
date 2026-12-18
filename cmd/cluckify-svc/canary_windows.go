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
	if probs := canary.ScopeProblems(live, canary.AllowedIDs(c.j, appID)...); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	// No direct Safe ↔ Strict switching (see canary.CheckTransition): the
	// current policy is never dropped before the new one is in place.
	if err := canary.CheckTransition(c.j.Mode == canary.ModeSafe, strictCount(live), len(c.j.Apps) > 0, mode); err != nil {
		return err
	}
	switch mode {
	case canary.ModeSafe:
		if err := c.ensureSafe(); err != nil {
			return err
		}
		if err := c.safe.AddCanary(appID); err != nil {
			return err // one transaction: nothing was added
		}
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
	// Safe Recovery objects disappear with the session, before Recover
	// counts – so record what closing it removed, or the event would
	// claim "0 removed" for a lifted program block.
	closed, lifted := 0, []string(nil)
	if c.safe != nil {
		if c.j != nil {
			closed = len(canary.ExpectedFor(c.j))
			for _, a := range c.j.Apps {
				lifted = append(lifted, filepath.Base(a.Path))
			}
		}
		c.safe.Close()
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
	if closed > 0 && c.j != nil {
		// Recover verified that 0 CLUCKIFY objects remain, so these are gone.
		ev := fmt.Sprintf("Safe Recovery session closed: %d filter(s) removed", closed)
		if len(lifted) > 0 {
			ev += " (block lifted: " + strings.Join(lifted, ", ") + ")"
		}
		ev += "; then " + c.j.LastEvent
		c.j.LastEvent = ev
		c.log.printf("canary remove: %s", ev)
		if err := c.save(); err != nil {
			c.log.printf("canary remove: could not record the event: %v", err)
		}
	}
	return nil
}

// strictCount counts live persistent or boot-time CLUCKIFY filters.
func strictCount(live []canary.Filter) int {
	n := 0
	for _, f := range live {
		if f.Persistent || f.BootTime {
			n++
		}
	}
	return n
}

func (c *canaryMgr) ensureSafe() error {
	if c.safe != nil {
		return nil
	}
	ss, err := wfpwrite.OpenSafe()
	if err != nil {
		return err
	}
	c.safe = ss
	return nil
}

func windowsDir() string {
	if d := os.Getenv("SystemRoot"); d != "" {
		return d
	}
	return `C:\Windows`
}

// appBlock blocks one program under Safe Recovery (stage C).
func (c *canaryMgr) appBlock(path string) error {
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
	clean, err := canary.ValidateAppPath(path, c.install, windowsDir())
	if err != nil {
		return err
	}
	appID, err := wfpwrite.AppIDOf(clean)
	if err != nil {
		return err
	}
	if c.j.Mode == canary.ModeStrict {
		return errors.New("the Strict Lockdown canary is active – remove it first (canary remove); program blocks use Safe Recovery only in stage C")
	}
	if c.j.HasApp(appID) {
		return fmt.Errorf("%s is already blocked", clean)
	}
	if len(c.j.Apps) >= canary.MaxApps {
		return fmt.Errorf("stage C allows at most %d blocked programs", canary.MaxApps)
	}
	raw, err := wfpread.Read()
	if err != nil {
		return err
	}
	canaryID, _ := wfpwrite.NTAppID(canary.Path(c.install))
	if probs := canary.ScopeProblems(wfpwrite.Owned(raw), canary.AllowedIDs(c.j, canaryID)...); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	if err := c.ensureSafe(); err != nil {
		return err
	}
	if err := c.safe.AddApp(appID); err != nil {
		return err // one transaction: nothing was added
	}
	c.j.Apps = append(c.j.Apps, canary.AppRule{Path: clean, AppID: appID, Applied: time.Now().UTC()})
	c.j.LastEvent = "program blocked (Safe Recovery): " + clean
	if err := c.save(); err != nil {
		// Never leave a rule the journal does not know about: roll back.
		c.j.RemoveApp(appID)
		if rerr := c.safe.RemoveApp(appID); rerr != nil {
			return fmt.Errorf("journal write failed (%v) and rolling back the block failed too (%v) – status reports it as unexpected; use canary remove", err, rerr)
		}
		return fmt.Errorf("journal could not be written (%v) – the block was rolled back, nothing changed", err)
	}
	c.log.printf("app: blocked %s (%s)", clean, appID)
	return nil
}

// appUnblock lifts the block for one program.
func (c *canaryMgr) appUnblock(path string) error {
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
	var rule *canary.AppRule
	for i := range c.j.Apps {
		if strings.EqualFold(c.j.Apps[i].Path, path) {
			rule = &c.j.Apps[i]
		}
	}
	if rule == nil {
		if clean, err := canary.ValidateAppPath(path, c.install, windowsDir()); err == nil {
			for i := range c.j.Apps {
				if strings.EqualFold(c.j.Apps[i].Path, clean) {
					rule = &c.j.Apps[i]
				}
			}
		}
	}
	if rule == nil {
		return fmt.Errorf("%s is not blocked by CLUCKIFY", path)
	}
	appID, p := rule.AppID, rule.Path
	if c.safe == nil {
		return errors.New("no Safe Recovery session – nothing to unblock (restart the service to clear the journal)")
	}
	if err := c.safe.RemoveApp(appID); err != nil {
		return err
	}
	c.j.RemoveApp(appID)
	c.j.LastEvent = "program unblocked: " + p
	if err := c.save(); err != nil {
		return fmt.Errorf("unblocked, but the journal could not be written (%v) – the next service start may report the program as lost", err)
	}
	c.log.printf("app: unblocked %s", p)
	// With nothing left to enforce, close the session so its provider and
	// sublayer go too (otherwise uninstall sees 2 leftover objects).
	if c.j.Mode == canary.ModeNone && len(c.j.Apps) == 0 {
		c.safe.Close()
		c.safe = nil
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
	st.LostApps, st.LostUnclean = c.j.LostApps, c.j.LostUnclean
	if raw == nil {
		return st
	}
	live := wfpwrite.Owned(raw)
	p := canary.CompareSpecs(canary.ExpectedFor(c.j), live)
	st.Expected, st.Present, st.Disabled, st.Missing, st.Extra = p.Expected, p.Present, p.Disabled, p.Missing, p.Extra
	appID := c.j.AppID
	if appID == "" {
		appID, _ = wfpwrite.NTAppID(st.Path)
	}
	st.Scope = canary.ScopeProblems(live, canary.AllowedIDs(c.j, appID)...)
	st.ScopeChecked = true
	for _, a := range c.j.Apps {
		k := canary.AppKeys(a.AppID)
		ap := canary.CompareSpecs(k[:], live)
		st.Apps = append(st.Apps, svcproto.AppStatus{Path: a.Path, AppID: a.AppID, Applied: a.Applied,
			Expected: ap.Expected, Present: ap.Present, Disabled: ap.Disabled})
	}
	return st
}
