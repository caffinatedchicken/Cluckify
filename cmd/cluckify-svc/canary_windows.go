//go:build windows

package main

import (
	"errors"
	"fmt"
	"github.com/caffinatedchicken/Cluckify/internal/authenticode"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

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
		c.repairLocked(msg)
	}
	c.checkIdentityLocked()
	c.save()
}

// repairLocked re-applies the journal's complete Strict set in one
// transaction and records the outcome as an integrity event. The caller
// holds c.mu and the journal lock.
func (c *canaryMgr) repairLocked(msg string) {
	now := time.Now().UTC()
	var out string
	if c.j.Mode == canary.ModeStrict {
		if _, appID, err := wfpwrite.CanaryAppID(c.install, c.exe); err != nil {
			out = msg + " – repair refused: " + err.Error()
		} else if !strings.EqualFold(appID, c.j.AppID) {
			out = msg + " – repair refused: canary app ID changed since it was applied"
		}
	}
	if out == "" {
		if err := wfpwrite.ApplyStrictSet(canary.StrictSet(c.j)); err != nil {
			out = msg + " – repair FAILED (the previous filters are unchanged): " + err.Error()
		} else {
			out = msg + " – repaired at " + now.Format(time.RFC3339)
		}
	}
	c.j.LastEvent = out
	c.j.Tamper, c.j.TamperAt = out, now
	c.log.printf("integrity: %s", out)
}

// verify is the periodic integrity check: Strict Lockdown filters that
// were removed or disabled by someone else are re-applied, and the event is
// kept as a critical warning until acknowledged. It never waits long for the
// journal lock: if cluckify-recover holds it, the check is skipped.
func (c *canaryMgr) verify() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jPath == "" {
		return
	}
	unlock, err := canary.LockJournal(filepath.Dir(c.jPath), 2*time.Second)
	if err != nil {
		return
	}
	defer unlock()
	c.reload()
	if c.err != nil {
		return
	}
	if c.checkIdentityLocked() {
		c.save()
	}
	if c.j.Class() != canary.ModeStrict {
		return
	}
	raw, err := wfpread.Read()
	if err != nil {
		c.log.printf("integrity: read WFP: %v", err)
		return
	}
	repair, msg := canary.CheckStrict(c.j, wfpwrite.Owned(raw))
	if !repair {
		return
	}
	c.repairLocked(msg + " (found by the periodic integrity check)")
	c.save()
}

// checkIdentityLocked reports (once per change) bound programs whose file
// no longer matches the one that was bound. WFP matches the path only: a
// replaced file would inherit the binding's permit, so this is an integrity
// event. The binding stays (still fail-closed: it can only reach its
// endpoint, whose profile then applies). Returns whether the journal changed.
func (c *canaryMgr) checkIdentityLocked() bool {
	changed := false
	for i := range c.j.Apps {
		a := &c.j.Apps[i]
		if a.IdentityChanged {
			continue
		}
		ch, why := canary.IdentityChanged(*a)
		if !ch {
			// Locks made before signers were recorded learn theirs now,
			// while the file is still the one that was bound.
			if a.Kind == canary.KindProxy && (a.Signer == "" || a.SignerIssuer == "") && a.SHA256 != "" {
				if si, err := authenticode.Verify(a.Path); err == nil {
					a.Signer, a.SignerIssuer = si.Subject, si.Issuer
					changed = true
				}
			}
			continue
		}
		if ok, note := trustedUpdate(a); ok {
			c.j.LastEvent = note
			c.log.printf("identity: %s", note)
			changed = true
			continue
		} else if note != "" {
			why += " – " + note
		}
		a.IdentityChanged = true
		msg := canary.IdentityWarning(filepath.Base(a.Path), a.Endpoint, why)
		c.j.Tamper, c.j.TamperAt, c.j.LastEvent = msg, time.Now().UTC(), msg
		c.log.printf("integrity: %s", msg)
		changed = true
	}
	return changed
}

// reapply re-applies the Safe Recovery rules that ended with the service –
// only when the user asks for it, and only for programs whose file is still
// the one that was bound.
func (c *canaryMgr) reapply() error {
	c.mu.Lock()
	unlock, err := c.lock()
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.reload()
	rules := append([]canary.AppRule(nil), c.j.LostRules...)
	unlock()
	c.mu.Unlock()
	if len(rules) == 0 {
		return errors.New("nothing to re-apply")
	}
	var problems []string
	for _, r := range rules {
		if ch, why := canary.IdentityChanged(r); ch {
			if ok, _ := trustedUpdate(&r); !ok {
				problems = append(problems, r.Path+": "+why+" – not re-applied")
				continue
			}
		}
		if err := c.appAdd(r.Path, canary.ModeSafe, r.Endpoint); err != nil && !strings.Contains(err.Error(), "already") {
			problems = append(problems, r.Path+": "+err.Error())
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if unlock, err := c.lock(); err == nil {
		c.reload()
		if c.err == nil {
			c.j.LostRules = nil
			c.j.Lost, c.j.LostApps, c.j.LostUnclean, c.j.LostAt = "", nil, false, time.Time{}
			c.save()
		}
		unlock()
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// autoReapply puts back the Safe Recovery rules that ended with a CLEAN
// service stop (shutdown, restart, service stop) – owner's choice A,
// 2026-12-27. After an unclean end (crash, kill) nothing is re-applied
// automatically: that is what Safe Recovery is for, so the user decides.
// Programs whose file changed since they were bound are left out and stay
// reported. Every outcome is written as the last event.
func (c *canaryMgr) autoReapply() {
	c.mu.Lock()
	unlock, err := c.lock()
	if err != nil {
		c.mu.Unlock()
		return
	}
	c.reload()
	if c.err != nil || len(c.j.LostRules) == 0 || c.j.LostUnclean {
		unlock()
		c.mu.Unlock()
		return
	}
	var names, paths []string
	for _, r := range c.j.LostRules {
		names = append(names, filepath.Base(r.Path))
		paths = append(paths, r.Path)
	}
	unlock()
	c.mu.Unlock()

	// Measure the startup window before the filters go in: how long after
	// Windows started, and which locked programs are already running. WFP
	// does not cut connections that are already open, so those programs
	// are only fully covered once they are restarted.
	uptime := uptimeSeconds()
	running := runningAmong(paths)
	err = c.reapply()
	when := fmt.Sprintf("%d s after Windows started", uptime)
	if uptime > 600 {
		// Not a Windows start: the service itself was restarted or updated.
		when = fmt.Sprintf("when the service started again (Windows has been running %d min)", uptime/60)
	}
	msg := fmt.Sprintf("Safe Recovery rule(s) re-applied automatically after a clean stop, %s: %s", when, strings.Join(names, ", "))
	if len(running) > 0 {
		msg += " – already running before the lock came back, restart to cover all its connections: " + groupRunning(running)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, lerr := c.lock()
	if lerr != nil {
		return
	}
	defer unlock()
	c.reload()
	if c.err != nil {
		return
	}
	if err != nil {
		msg = "automatic re-apply after a clean stop was incomplete – " + err.Error() + " – these programs are NOT protected until you lock them again"
		c.j.Lost, c.j.LostAt, c.j.LostUnclean = msg, time.Now().UTC(), false
	}
	c.j.ReappliedAt, c.j.ReappliedUptime, c.j.PreLockRunning = time.Now().UTC(), uptime, running
	c.j.LastEvent = msg
	c.log.printf("canary: %s", msg)
	c.save()
}

// ack acknowledges the loss and integrity warnings kept in the journal.
func (c *canaryMgr) ack() error {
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
	if c.j.Lost == "" && c.j.Tamper == "" && len(c.j.LostRules) == 0 {
		return nil
	}
	// Acknowledging a loss accepts it: the ended Safe rules are dropped too,
	// so a later "re-apply" cannot bring back rules the user has let go.
	c.j.Lost, c.j.LostApps, c.j.LostUnclean, c.j.LostAt = "", nil, false, time.Time{}
	c.j.LostRules = nil
	c.j.Tamper, c.j.TamperAt = "", time.Time{}
	c.j.PreLockRunning = nil
	c.j.LastEvent = "warnings acknowledged at " + time.Now().UTC().Format(time.RFC3339)
	c.log.printf("ack: loss/integrity warnings acknowledged")
	return c.save()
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
	if probs := canary.Scope(c.j, appID, live); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	// No direct Safe ↔ Strict switching (see canary.CheckTransition): the
	// current policy is never dropped before the new one is in place.
	safeApps := len(c.j.Apps) > 0 && c.j.AppMode != canary.ModeStrict
	if mode == canary.ModeSafe && len(c.j.Apps) > 0 && c.j.AppMode == canary.ModeStrict {
		return errors.New("programs are blocked under Strict Lockdown – the Safe Recovery canary is not available until they are unblocked")
	}
	if err := canary.CheckTransition(c.j.Mode == canary.ModeSafe, strictCount(live), safeApps, mode); err != nil {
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
		if c.safe != nil {
			// Only an empty session can be open here (CheckTransition refused
			// any Safe policy); close it before the persistent provider is added.
			c.safe.Close()
			c.safe = nil
		}
		next := *c.j
		next.Mode, next.AppID = canary.ModeStrict, appID
		if err := wfpwrite.ApplyStrictSet(canary.StrictSet(&next)); err != nil {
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
	if c.j != nil {
		for _, a := range c.j.Apps {
			lifted = append(lifted, filepath.Base(a.Path))
		}
	}
	if c.safe != nil {
		if c.j != nil && c.j.Class() == canary.ModeSafe {
			closed = len(canary.ExpectedFor(c.j))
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
	if (closed > 0 || len(lifted) > 0) && c.j != nil {
		// Recover verified that 0 CLUCKIFY objects remain, so these are gone.
		ev := ""
		if closed > 0 {
			ev = fmt.Sprintf("Safe Recovery session closed: %d filter(s) removed", closed)
		}
		if len(lifted) > 0 {
			if ev != "" {
				ev += " "
			}
			ev += "(block lifted: " + strings.Join(lifted, ", ") + ")"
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

// appBlock blocks one program under Safe Recovery (stage C) or Strict
// Lockdown (stage D).
func (c *canaryMgr) appBlock(path string, mode canary.Mode) error { return c.appAdd(path, mode, "") }

// appBind binds one program to a CLUCKIFY endpoint (stage E): it may then
// only reach that endpoint; everything else is blocked.
func (c *canaryMgr) appBind(path, endpoint string, mode canary.Mode) error {
	ep, err := canary.ValidateEndpoint(endpoint)
	if err != nil {
		return err
	}
	return c.appAdd(path, mode, ep)
}

// appAdd adds a block (endpoint "") or a proxy binding.
func (c *canaryMgr) appAdd(path string, mode canary.Mode, endpoint string) error {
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
	if c.j.HasApp(appID) {
		return fmt.Errorf("%s already has a CLUCKIFY rule (blocked or locked to a port) – remove it first (app unblock / unbind)", clean)
	}
	raw, err := wfpread.Read()
	if err != nil {
		return err
	}
	live := wfpwrite.Owned(raw)
	unrecorded := 0
	if c.j.Class() != canary.ModeStrict {
		unrecorded = strictCount(live)
	}
	if err := canary.CheckAppBlock(c.j, mode, unrecorded); err != nil {
		return err
	}
	canaryID, _ := wfpwrite.NTAppID(canary.Path(c.install))
	if probs := canary.Scope(c.j, canaryID, live); len(probs) > 0 {
		return fmt.Errorf("existing CLUCKIFY objects fail the scope check – remove them first: %s", strings.Join(probs, "; "))
	}
	rule := canary.AppRule{Path: clean, AppID: appID, Applied: time.Now().UTC()}
	// A new rule for this program supersedes an ended Safe rule for it.
	kept := c.j.LostRules[:0]
	for _, r := range c.j.LostRules {
		if !strings.EqualFold(r.Path, clean) {
			kept = append(kept, r)
		}
	}
	c.j.LostRules = kept
	what := "program blocked"
	if endpoint != "" {
		// Record the program's identity: WFP matches the path only, so a
		// replaced file must be reported, not silently trusted.
		sum, size, mod, err := canary.Identity(clean)
		if err != nil {
			return fmt.Errorf("%s: cannot read the program file: %w", clean, err)
		}
		rule.Kind, rule.Endpoint, rule.SHA256, rule.Size, rule.ModTime = canary.KindProxy, endpoint, sum, size, mod
		if si, err := authenticode.Verify(clean); err == nil { // offline; "" if unsigned
			rule.Signer, rule.SignerIssuer = si.Subject, si.Issuer
		}
		what = "program bound to " + endpoint
	}
	if mode == canary.ModeStrict {
		return c.blockStrictLocked(rule)
	}
	if err := c.ensureSafe(); err != nil {
		return err
	}
	specs := c.j.KeysFor(rule)
	if c.j.AppMode == canary.ModeStrict { // cannot happen (CheckAppBlock), but never mix
		return errors.New("Strict Lockdown is active")
	}
	if err := c.safe.AddApp(appID, specs, rule.Kind == canary.KindProxy); err != nil {
		return err // one transaction: nothing was added
	}
	c.j.Apps = append(c.j.Apps, rule)
	c.j.AppMode = canary.ModeNone
	c.j.LastEvent = what + " (Safe Recovery): " + clean
	if err := c.save(); err != nil {
		// Never leave a rule the journal does not know about: roll back.
		c.j.RemoveApp(appID)
		if rerr := c.safe.RemoveApp(appID, specs); rerr != nil {
			return fmt.Errorf("journal write failed (%v) and rolling back the block failed too (%v) – status reports it as unexpected; use canary remove", err, rerr)
		}
		return fmt.Errorf("journal could not be written (%v) – the block was rolled back, nothing changed", err)
	}
	c.log.printf("app: %s %s (%s) under Safe Recovery", what, clean, appID)
	return nil
}

// blockStrictLocked adds a Strict Lockdown block. Order (fail towards
// blocking): the journal is written FIRST, then the complete Strict set is
// applied in one transaction. A crash in between leaves a journal that the
// next service start repairs by applying the block – never a filter the
// journal does not know about. If applying fails, the previous journal is
// restored and the previous filters are unchanged.
func (c *canaryMgr) blockStrictLocked(rule canary.AppRule) error {
	if c.safe != nil {
		// Only an empty session can be open here (CheckAppBlock refused any
		// Safe policy): close it so its dynamic provider cannot clash with
		// the persistent one.
		c.safe.Close()
		c.safe = nil
	}
	prev := *c.j
	prev.Apps = append([]canary.AppRule(nil), c.j.Apps...)
	c.j.Apps = append(c.j.Apps, rule)
	c.j.AppMode = canary.ModeStrict
	c.j.LastEvent = "program blocked (Strict Lockdown): " + rule.Path
	if rule.Kind == canary.KindProxy {
		c.j.LastEvent = "program bound to " + rule.Endpoint + " (Strict Lockdown): " + rule.Path
	}
	if err := c.save(); err != nil {
		*c.j = prev
		return fmt.Errorf("journal could not be written (%v) – nothing was changed", err)
	}
	if err := wfpwrite.ApplyStrictSet(canary.StrictSet(c.j)); err != nil {
		*c.j = prev
		if serr := c.save(); serr != nil {
			c.log.printf("app: strict block of %s failed (%v) and the journal could not be restored (%v)", rule.Path, err, serr)
			return fmt.Errorf("Strict Lockdown block failed (%v), and the journal could not be restored (%v) – the next service start will try to apply the block; check the service page", err, serr)
		}
		return fmt.Errorf("Strict Lockdown block failed – nothing was changed: %w", err)
	}
	if rule.Kind == canary.KindProxy {
		c.log.printf("app: bound %s (%s) to %s under Strict Lockdown (persistent + boot-time)", rule.Path, rule.AppID, rule.Endpoint)
	} else {
		c.log.printf("app: blocked %s (%s) under Strict Lockdown (persistent + boot-time)", rule.Path, rule.AppID)
	}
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
		return fmt.Errorf("%s is not blocked or bound by CLUCKIFY", path)
	}
	appID, p := rule.AppID, rule.Path
	specs := c.j.KeysFor(*rule)
	if c.j.AppMode == canary.ModeStrict {
		return c.unblockStrictLocked(appID, p)
	}
	if c.safe == nil {
		return errors.New("no Safe Recovery session – nothing to unblock (restart the service to clear the journal)")
	}
	if err := c.safe.RemoveApp(appID, specs); err != nil {
		return err
	}
	c.j.RemoveApp(appID)
	c.j.Tamper = canary.MarkBindingRemoved(c.j.Tamper, p)
	c.j.LastEvent = "program unblocked / unbound: " + p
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

// unblockStrictLocked lifts a Strict Lockdown block. Order (fail towards
// blocking): the filters are replaced FIRST (one transaction; the remaining
// set, or nothing), then the journal is written. A crash in between leaves
// a journal that still lists the program, so the next start re-applies the
// block rather than silently dropping it. If the journal cannot be written,
// the previous set is re-applied.
func (c *canaryMgr) unblockStrictLocked(appID, p string) error {
	prev := *c.j
	prev.Apps = append([]canary.AppRule(nil), c.j.Apps...)
	next := *c.j
	next.Apps = append([]canary.AppRule(nil), c.j.Apps...)
	next.RemoveApp(appID)
	if len(next.Apps) == 0 {
		next.AppMode = canary.ModeNone
	}
	if err := wfpwrite.ApplyStrictSet(canary.StrictSet(&next)); err != nil {
		return fmt.Errorf("unblock failed – the block is still in place: %w", err)
	}
	next.Tamper = canary.MarkBindingRemoved(next.Tamper, p)
	next.LastEvent = "program unblocked (Strict Lockdown lifted): " + p
	*c.j = next
	if err := c.save(); err != nil {
		*c.j = prev
		if rerr := wfpwrite.ApplyStrictSet(canary.StrictSet(c.j)); rerr != nil {
			c.log.printf("app: unblock of %s: journal write failed (%v) and re-applying the block failed (%v)", p, err, rerr)
			return fmt.Errorf("the block was lifted but the journal could not be written (%v), and restoring the block failed (%v) – the next service start re-applies it", err, rerr)
		}
		return fmt.Errorf("journal could not be written (%v) – the block was restored, nothing changed", err)
	}
	c.log.printf("app: unblocked %s (Strict Lockdown)", p)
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
	st.ReappliedAt, st.ReappliedUptime, st.PreLockRunning = c.j.ReappliedAt, c.j.ReappliedUptime, c.j.PreLockRunning
	st.AppMode, st.Tamper, st.TamperAt = string(c.j.AppMode), c.j.Tamper, c.j.TamperAt
	for _, r := range c.j.LostRules {
		st.Reapply = append(st.Reapply, svcproto.AppStatus{Path: r.Path, Kind: r.Kind, Endpoint: r.Endpoint})
	}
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
	st.Scope = canary.Scope(c.j, appID, live)
	st.ScopeChecked = true
	for _, a := range c.j.Apps {
		ap := canary.CompareSpecs(c.j.KeysFor(a), live)
		st.Apps = append(st.Apps, svcproto.AppStatus{Path: a.Path, AppID: a.AppID, Applied: a.Applied,
			Expected: ap.Expected, Present: ap.Present, Disabled: ap.Disabled,
			Kind: a.Kind, Endpoint: a.Endpoint, IdentityChanged: a.IdentityChanged})
	}
	return st
}

// trustedUpdate decides whether a changed program file is a normal update:
// it must carry a valid Authenticode signature (checked offline) from the
// same signer that was recorded when it was locked. If so, the stored
// identity is refreshed and a calm note is returned. Otherwise ok is false
// and note says why (for the integrity warning).
func trustedUpdate(a *canary.AppRule) (ok bool, note string) {
	if a.Kind != canary.KindProxy || a.Signer == "" || a.SignerIssuer == "" {
		return false, ""
	}
	// A real, offline signature verification – never a name read from the
	// file's version information.
	si, err := authenticode.Verify(a.Path)
	switch {
	case err != nil:
		return false, "the new file has no valid signature (" + err.Error() + ")"
	case si.Subject != a.Signer || si.Issuer != a.SignerIssuer:
		return false, "the new file is signed by " + si.Subject + " (issued by " + si.Issuer + "), not by " + a.Signer + " (issued by " + a.SignerIssuer + ")"
	}
	sg := si.Subject
	sum, size, mod, err := canary.Identity(a.Path)
	if err != nil {
		return false, ""
	}
	old := a.SHA256
	a.SHA256, a.Size, a.ModTime = sum, size, mod
	return true, filepath.Base(a.Path) + " was updated – signed by " + sg + ", the same as when it was locked – lock kept, identity updated (SHA-256 " + shortSum(old) + " → " + shortSum(sum) + ")"
}

func shortSum(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

var procGetTickCount64 = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

// uptimeSeconds is how long Windows has been running.
func uptimeSeconds() int64 {
	ms, _, _ := procGetTickCount64.Call()
	return int64(ms / 1000)
}

// runningAmong returns "name (PID n)|path" for running processes whose
// image is one of paths (case-insensitive).
func runningAmong(paths []string) []string {
	want := map[string]bool{}
	for _, p := range paths {
		want[strings.ToLower(p)] = true
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []string
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if err != nil {
			continue
		}
		buf := make([]uint16, 1024)
		n := uint32(len(buf))
		qerr := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		windows.CloseHandle(h)
		if qerr != nil {
			continue
		}
		p := windows.UTF16ToString(buf[:n])
		if want[strings.ToLower(p)] {
			out = append(out, fmt.Sprintf("%s (PID %d)|%s", filepath.Base(p), e.ProcessID, p))
		}
	}
	return out
}

// groupRunning turns "name (PID n)|path" entries into "firefox.exe (12
// processes), discord.exe".
func groupRunning(entries []string) string {
	count := map[string]int{}
	var order []string
	for _, e := range entries {
		n := strings.SplitN(strings.SplitN(e, "|", 2)[0], " (PID", 2)[0]
		if count[n] == 0 {
			order = append(order, n)
		}
		count[n]++
	}
	var out []string
	for _, n := range order {
		if count[n] > 1 {
			out = append(out, fmt.Sprintf("%s (%d processes)", n, count[n]))
		} else {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}
