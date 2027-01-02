//go:build windows

package gui

import (
	"fmt"
	"github.com/caffinatedchicken/Cluckify/internal/audit"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/appblock"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/update"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

// servicePage shows the optional privileged service (WFP 0.3). Stage A is
// read-only: it displays what the Windows Filtering Platform contains and
// changes nothing. The portable proxy works without this service.
type servicePage struct {
	title, note, state, detail       HWND
	list                             *vlist
	rows                             []svcproto.ProviderInfo
	refresh, install, uninstall, rec HWND
	canary                           HWND // canary state line
	cSafe, cStrict, cRemove, rRemove HWND
	aBlock, aBlockStrict, aUnblock   HWND
	bBind, bReapply                  HWND
	apps                             []svcproto.AppStatus
	busy                             bool
	done                             chan svcResult
}

type svcResult struct {
	state   svcclient.State
	resp    *svcproto.Response
	err     error
	running map[string]bool // running image names (watchdog only)
}

func (a *App) buildService() {
	T := i18n.T
	p := &a.sv
	p.done = make(chan svcResult, 1)
	p.title = a.label(T("svc.title"), roleText)
	p.note = a.label(T("svc.note"), roleMuted)
	p.state = a.label("", roleText)
	p.detail = a.label("", roleMuted)
	p.list = a.list([]colDef{{"svc.col.kind", 130}, {"svc.col.name", 330}, {"svc.col.filters", 70}, {"svc.col.block", 70},
		{"svc.col.permit", 70}, {"svc.col.hard", 90}, {"svc.col.pers", 80}, {"svc.col.boot", 70}},
		a.svcCell, func(r int) (COLORREF, bool) {
			if r < len(p.rows) && p.rows[r].Kind == svcproto.KindCluckify {
				return a.pal.accent, true
			}
			return 0, false
		}, func(r int) string {
			if r < len(p.rows) {
				return p.rows[r].Key
			}
			return ""
		})
	p.refresh = a.button(T("svc.refresh"), rolePrimary, a.svcRefresh)
	p.install = a.button(T("svc.install"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "install --pause", "svc.install.confirm") })
	p.uninstall = a.button(T("svc.uninstall"), roleButton, func() {
		// Uninstalling removes the locks before the service disappears; do
		// not mistake that moment for "the user removed the last lock".
		a.svw.keepMemUntil = time.Now().Add(5 * time.Minute)
		a.svcElevated(svcproto.ServiceExe, "uninstall --pause", "svc.uninstall.confirm")
	})
	p.rec = a.button(T("svc.recover"), roleButton, func() { a.svcElevated(svcproto.RecoverExe, "--list --all --pause", "") })
	p.canary = a.label("", roleText)
	p.cSafe = a.button(T("svc.c.safe"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary safe --pause", "svc.c.safe.confirm") })
	p.cStrict = a.button(T("svc.c.strict"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary strict --pause", "svc.c.strict.confirm") })
	p.cRemove = a.button(T("svc.c.remove"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary remove --pause", "") })
	p.rRemove = a.button(T("svc.r.remove"), roleButton, func() { a.svcElevated(svcproto.RecoverExe, "--remove --pause", "svc.r.remove.confirm") })
	p.aBlock = a.button(T("svc.a.block"), roleButton, func() { a.svcAppBlock(false) })
	p.aBlockStrict = a.button(T("svc.a.blockstrict"), roleButton, func() { a.svcAppBlock(true) })
	p.aUnblock = a.button(T("svc.a.unblock"), roleButton, a.svcAppUnblock)
	p.bBind = a.button(T("bind.btn"), roleButton, a.svcAppBind)
	p.bReapply = a.button(T("bind.reapply"), roleButton, func() {
		a.svcElevated(svcproto.ServiceExe, "app reapply --pause", "bind.reapply.confirm")
	})
}

// svcAppBlock lets the user pick one program and blocks it under Safe
// Recovery (stage C) or Strict Lockdown (stage D) through the elevated
// command line (administrator approval).
func (a *App) svcAppBlock(strict bool) {
	T := i18n.T
	path, ok := fileDialogFilter(a.hwnd, false, T("svc.a.pick"), "", "Programs (*.exe)\x00*.exe\x00", "exe")
	if !ok {
		return
	}
	key, args := "svc.a.confirm", `app block "`+path+`" --pause`
	if strict {
		key, args = "svc.a.confirmstrict", `app block --strict "`+path+`" --pause`
	}
	if msgBox(a.hwnd, fmt.Sprintf(T(key), path), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	a.svcElevated(svcproto.ServiceExe, args, "")
}

func (a *App) svcAppUnblock() {
	T := i18n.T
	def := ""
	if len(a.sv.apps) > 0 {
		def = a.sv.apps[0].Path
	}
	path, ok := fileDialogFilter(a.hwnd, false, T("svc.a.pickun"), def, "Programs (*.exe)\x00*.exe\x00", "exe")
	if !ok {
		return
	}
	a.svcElevated(svcproto.ServiceExe, `app unblock "`+path+`" --pause`, "")
}

func (a *App) layoutService(x0, y, cw, ch int) {
	S := a.S
	p := &a.sv
	move(p.title, x0, y, cw, S(26))
	move(p.note, x0, y+S(26), cw, S(62))
	move(p.state, x0, y+S(92), cw, S(26))
	move(p.detail, x0, y+S(118), cw, S(44))
	bx := x0
	for _, b := range []HWND{p.refresh, p.install, p.uninstall, p.rec} {
		move(b, bx, y+S(166), S(220), S(30))
		bx += S(228)
	}
	move(p.canary, x0, y+S(204), cw, S(64))
	bx = x0
	for _, b := range []HWND{p.cSafe, p.cStrict, p.cRemove, p.rRemove} {
		move(b, bx, y+S(272), S(220), S(30))
		bx += S(228)
	}
	bx = x0
	for _, b := range []HWND{p.aBlock, p.aBlockStrict, p.aUnblock} {
		move(b, bx, y+S(310), S(220), S(30))
		bx += S(228)
	}
	bx = x0
	for _, b := range []HWND{p.bBind, p.bReapply} {
		move(b, bx, y+S(348), S(300), S(30))
		bx += S(308)
	}
	ly := y + S(388)
	move(p.list.h, x0, ly, cw, max(ch-(ly-y), S(80)))
}

// svcRefresh queries the service in the background.
func (a *App) svcRefresh() {
	p := &a.sv
	if p.busy {
		return
	}
	p.busy = true
	setText(p.state, i18n.T("svc.querying"))
	go func() {
		st, _ := svcclient.ServiceState()
		var r svcResult
		r.state = st
		if st == svcclient.Running {
			r.resp, r.err = svcclient.Query(svcproto.OpStatus)
		}
		p.done <- r
	}()
}

// pollService picks up finished queries (called from tick).
func (a *App) pollService() {
	p := &a.sv
	select {
	case r := <-p.done:
		p.busy = false
		a.showService(r)
	default:
	}
}

func (a *App) showService(r svcResult) {
	T := i18n.T
	p := &a.sv
	var rows []svcproto.ProviderInfo
	setText(p.canary, "")
	// Re-apply is only meaningful when Safe rules ended with the service;
	// otherwise it is greyed out so it is not mistaken for "lock".
	enable(p.bReapply, r.state == svcclient.Running && r.err == nil && r.resp != nil && r.resp.Status != nil && r.resp.Status.Canary != nil && len(r.resp.Status.Canary.Reapply) > 0)
	switch {
	case r.state == svcclient.NotInstalled:
		setText(p.state, T("svc.st.notinstalled"))
		setText(p.detail, T("svc.portable"))
	case r.state != svcclient.Running:
		setText(p.state, T("svc.st.stopped"))
		setText(p.detail, T("svc.portable"))
	case r.err != nil:
		setText(p.state, T("svc.st.error"))
		setText(p.detail, r.err.Error())
	default:
		st := r.resp.Status
		state := fmt.Sprintf(T("svc.st.running"), st.ServiceVersion, r.resp.Stage)
		// This window is older than the service: usually an old Cluckify.exe still running
		// from another folder or the tray (found twice by the owner). Say it plainly.
		if st.ServiceVersion != "" && update.Newer(version.Version, st.ServiceVersion) {
			warn := fmt.Sprintf(T("svc.gui.older"), version.Version, st.ServiceVersion)
			state += "  ·  " + warn
			setText(a.aboutVer, version.Name+" "+version.Version+"  ·  "+warn)
		}
		setText(p.state, state)
		var parts []string
		if st.WFP != nil {
			w := st.WFP
			rows = w.Providers
			parts = append(parts, fmt.Sprintf(T("svc.wfp"), w.TotalFilters, len(w.Providers), w.CluckifyObjects))
			if w.Has(svcproto.KindProtonVPN) {
				parts = append(parts, T("svc.protonvpn"))
			}
		}
		parts = append(parts, fwText(st.Firewall))
		for _, e := range st.Errors {
			parts = append(parts, T("err")+": "+e)
		}
		setText(p.detail, strings.Join(parts, " · "))
		setText(p.canary, canaryText(st.Canary))
		p.apps = nil
		if st.Canary != nil {
			p.apps = st.Canary.Apps
		}
	}
	a.update(p.list, func() int { p.rows = rows; return len(rows) })
}

func fwText(f svcproto.FirewallState) string {
	v := func(b *bool) string {
		switch {
		case b == nil:
			return "?"
		case *b:
			return i18n.T("svc.on")
		}
		return i18n.T("svc.off")
	}
	return fmt.Sprintf(i18n.T("svc.fw"), v(f.Domain), v(f.Private), v(f.Public))
}

func (a *App) svcCell(r, c int) string {
	p := &a.sv
	if r >= len(p.rows) {
		return ""
	}
	x := p.rows[r]
	switch c {
	case 0:
		return i18n.T("svc.kind." + string(x.Kind))
	case 1:
		return x.Name
	case 2:
		return fmt.Sprint(x.Filters)
	case 3:
		return fmt.Sprint(x.Block)
	case 4:
		return fmt.Sprint(x.Permit)
	case 5:
		return fmt.Sprint(x.HardPermit)
	case 6:
		return fmt.Sprint(x.PersistentF)
	case 7:
		return fmt.Sprint(x.BootTimeF)
	}
	return ""
}

// svcElevated starts cluckify-svc / cluckify-recover from the folder of
// Cluckify.exe with a UAC prompt. CLUCKIFY itself never runs elevated.
func (a *App) svcElevated(exe, args, confirmKey string) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(self), exe)
	if _, err := os.Stat(path); err != nil {
		msgBox(a.hwnd, fmt.Sprintf(i18n.T("svc.missing"), exe, filepath.Dir(self)), version.Name, MB_ICONINFO)
		return
	}
	if confirmKey != "" && msgBox(a.hwnd, i18n.T(confirmKey), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	pShellExecuteW.Call(a.hwnd, u16p("runas"), u16p(path), u16p(args), u16p(filepath.Dir(path)), SW_SHOWNORMAL)
}

// canaryText is the one-paragraph canary state for the Service page.
func canaryText(c *svcproto.CanaryStatus) string {
	T := i18n.T
	if c == nil {
		return T("svc.c.unknown")
	}
	var parts []string
	switch c.Mode {
	case "safe":
		parts = append(parts, fmt.Sprintf(T("svc.c.mode.safe"), c.Present, c.Expected))
	case "strict":
		parts = append(parts, fmt.Sprintf(T("svc.c.mode.strict"), c.Present, c.Expected))
	default:
		parts = append(parts, T("svc.c.mode.none"))
	}
	if c.Disabled > 0 {
		parts = append(parts, fmt.Sprintf(T("svc.c.disabled"), c.Disabled))
	}
	line, bline := "svc.a.line", "bind.line"
	if c.AppMode == "strict" {
		line, bline = "svc.a.linestrict", "bind.linestrict"
	}
	for _, ap := range c.Apps {
		if ap.Kind == "proxy" {
			parts = append(parts, fmt.Sprintf(T(bline), filepath.Base(ap.Path), ap.Endpoint, ap.Present, ap.Expected))
			continue
		}
		parts = append(parts, fmt.Sprintf(T(line), filepath.Base(ap.Path), ap.Present, ap.Expected))
	}
	for _, r := range c.Reapply {
		parts = append(parts, fmt.Sprintf(T("bind.ended"), filepath.Base(r.Path)))
	}
	if c.PathExists {
		parts = append(parts, T("svc.c.exists"))
	}
	switch {
	case !c.ScopeChecked:
	case len(c.Scope) == 0:
		parts = append(parts, T("svc.c.scope.ok"))
	default:
		parts = append(parts, T("svc.c.scope.bad")+" "+strings.Join(c.Scope, "; "))
	}
	if c.Lost != "" {
		parts = append(parts, "⚠ "+lostText(c))
	}
	if c.Tamper != "" {
		parts = append(parts, "⚠ "+fmt.Sprintf(T("svc.w.tamper"), c.TamperAt.Local().Format("2006-01-02 15:04"), audit.TranslateEvent(c.Tamper)))
	}
	if c.Error != "" {
		parts = append(parts, T("err")+": "+c.Error)
	} else if c.LastEvent != "" && c.Lost == "" {
		parts = append(parts, T("svc.c.last")+" "+audit.TranslateEvent(c.LastEvent))
	}
	return strings.Join(parts, " · ")
}

// --- watchdog ---------------------------------------------------------------

// svcWatch keeps an eye on program blocks while CLUCKIFY runs and turns
// what it finds into critical warnings: one pop-up per new event (if the
// user allows critical pop-ups) and a line on the dashboard until the
// condition is resolved or acknowledged. Called from tick; the query runs in
// the background so the window never waits for it.
//
//   - Safe Recovery, service gone: the blocks ended – the programs have
//     network access again (lost protection).
//   - Strict Lockdown, service gone: Windows keeps enforcing the blocks, but
//     nothing checks them until the service runs again (integrity).
//   - Service reports a loss, an integrity event (filters removed or
//     disabled by someone else), or a block that is not fully in place
//     (failed enforcement).
type svcWatch struct {
	next       time.Time
	busy       bool
	done       chan svcResult
	journal    *appblock.List
	apps       []string // blocked programs (base names)
	strict     bool     // the blocks are Strict Lockdown
	gone       bool     // Safe Recovery blocks ended because the service is gone
	unverified bool     // Strict Lockdown blocks while the service is not running
	lost       string   // unacknowledged loss reported by the service
	tamper     string   // unacknowledged integrity event reported by the service
	broken     []string // blocks not fully in place
	redirect   string   // redirecting software active while programs are locked
	shown      map[string]bool
	// Remembered locks: sawDown = the service was missing or stopped since
	// the last good status (or CLUCKIFY just started, so we do not know);
	// restore = remembered blocks/locks the service no longer has.
	sawDown, seenGood bool
	restore           []config.RememberedLock
	locked            []svcproto.AppStatus // the service's current blocks/locks (for the dashboard routes)
	keepMemUntil      time.Time            // during an uninstall: never forget remembered locks
	reapply           []svcproto.AppStatus // Safe rules that ended and wait for "Reapply"
	preLock           []string             // "name (PID n)|path": running before an automatic re-apply
	preLockUptime     int64
}

func (a *App) watchService() {
	w := &a.svw
	if w.done == nil {
		w.done = make(chan svcResult, 1)
	}
	select {
	case r := <-w.done:
		w.busy = false
		a.watchResult(r)
	default:
	}
	if w.busy || time.Now().Before(w.next) {
		return
	}
	w.busy, w.next = true, time.Now().Add(15*time.Second)
	if w.journal == nil {
		w.journal = appblock.New(filepath.Join(os.Getenv("ProgramData"), "CLUCKIFY", appblock.JournalName))
	}
	go func() {
		st, _ := svcclient.ServiceState()
		r := svcResult{state: st}
		if st == svcclient.Running {
			r.resp, r.err = svcclient.Query(svcproto.OpStatus)
			r.running = winapi.RunningImages()
		}
		w.done <- r
	}()
}

type watchEvent struct{ key, title, text string }

func (a *App) watchResult(r svcResult) {
	T := i18n.T
	w := &a.svw
	switch {
	case r.state == svcclient.NotInstalled:
		w.apps, w.strict, w.gone, w.unverified, w.lost, w.tamper, w.broken = nil, false, false, false, "", "", nil
		w.sawDown, w.locked = true, nil
	case r.state != svcclient.Running:
		// The journal still lists the programs the service had blocked
		// (Safe blocks are only cleared at the next service start), so this
		// works even if the service died before we ever asked it.
		w.apps = w.apps[:0]
		for _, p := range w.journal.Paths() {
			w.apps = append(w.apps, filepath.Base(p))
		}
		w.strict = w.journal.Strict()
		w.gone = len(w.apps) > 0 && !w.strict
		w.unverified = len(w.apps) > 0 && w.strict
		w.broken = nil
		w.sawDown, w.locked = true, nil
	case r.err == nil && r.resp != nil && r.resp.Status != nil && r.resp.Status.Canary != nil:
		c := r.resp.Status.Canary
		w.apps, w.broken = w.apps[:0], nil
		for _, ap := range c.Apps {
			name := filepath.Base(ap.Path)
			w.apps = append(w.apps, name)
			if ap.Present < ap.Expected || ap.Disabled > 0 {
				w.broken = append(w.broken, fmt.Sprintf(T("svc.w.broken"), name, ap.Present, ap.Expected, ap.Disabled))
			}
		}
		w.strict = c.AppMode == "strict"
		w.lost, w.gone, w.unverified = lostText(c), false, false
		a.rememberLocks(c)
		w.redirect = ""
		locks := false
		for _, ap := range c.Apps {
			locks = locks || ap.Kind == "proxy"
		}
		if active, _ := r.resp.Status.WFP.RedirectorsRunning(r.running); locks && len(active) > 0 {
			w.redirect = fmt.Sprintf(T("bind.redirect"), strings.Join(active, ", "))
		}
		w.tamper = ""
		if c.Tamper != "" {
			w.tamper = fmt.Sprintf(T("svc.w.tamper"), c.TamperAt.Local().Format("2006-01-02 15:04"), audit.TranslateEvent(c.Tamper))
		}
	}
	var evs []watchEvent
	names := strings.Join(w.apps, ", ")
	if w.gone {
		evs = append(evs, watchEvent{"gone:" + names, T("svc.w.gone.title"), fmt.Sprintf(T("svc.w.gone"), names)})
	}
	if w.unverified {
		evs = append(evs, watchEvent{"unverified:" + names, T("svc.w.unverified.title"), fmt.Sprintf(T("svc.w.unverified"), names)})
	}
	if w.lost != "" {
		evs = append(evs, watchEvent{"lost:" + w.lost, T("svc.w.lost.title"), w.lost})
	}
	if w.tamper != "" {
		evs = append(evs, watchEvent{"tamper:" + w.tamper, T("svc.w.tamper.title"), w.tamper})
	}
	for _, b := range w.broken {
		evs = append(evs, watchEvent{"broken:" + b, T("svc.w.broken.title"), b})
	}
	if w.redirect != "" {
		evs = append(evs, watchEvent{"redirect:" + w.redirect, T("bind.redirect.title"), w.redirect})
	}
	if l := restoreLine(w.restore); l != "" {
		evs = append(evs, watchEvent{"restore:" + l, T("svc.w.restore.title"), l})
	}
	now := map[string]bool{}
	for _, e := range evs {
		now[e.key] = true
		if !w.shown[e.key] {
			a.notify(notify.Critical, e.key, e.title, e.text, true)
		}
	}
	w.shown = now // an event that ends and comes back is announced again
}

// watchLines returns the dashboard lines for the watchdog.
func (a *App) watchLines() []string {
	w := &a.svw
	names := strings.Join(w.apps, ", ")
	var out []string
	if w.gone {
		out = append(out, fmt.Sprintf(i18n.T("svc.w.gone"), names))
	}
	if w.unverified {
		out = append(out, fmt.Sprintf(i18n.T("svc.w.unverified"), names))
	}
	if w.lost != "" {
		out = append(out, w.lost)
	}
	if w.tamper != "" {
		out = append(out, w.tamper)
	}
	out = append(out, w.broken...)
	if w.redirect != "" {
		out = append(out, w.redirect)
	}
	if l := restoreLine(w.restore); l != "" {
		out = append(out, l)
	}
	if alive := a.preLockAlive(); len(alive) > 0 {
		if w.preLockUptime > 600 { // the service was restarted, not Windows
			out = append(out, fmt.Sprintf(i18n.T("svc.w.prelock.svc"), groupNames(alive)))
		} else {
			out = append(out, fmt.Sprintf(i18n.T("svc.w.prelock"), groupNames(alive), w.preLockUptime))
		}
	}
	return out
}

// groupNames turns ["firefox.exe (PID 1)", "firefox.exe (PID 2)"] into
// "firefox.exe (2 processes)".
func groupNames(disp []string) string {
	count := map[string]int{}
	var order []string
	for _, d := range disp {
		n := strings.SplitN(d, " (PID", 2)[0]
		if count[n] == 0 {
			order = append(order, n)
		}
		count[n]++
	}
	var out []string
	for _, n := range order {
		if count[n] > 1 {
			out = append(out, fmt.Sprintf(i18n.T("svc.procs"), n, count[n]))
		} else {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}

// preLockAlive lists the programs that were running before their lock came
// back automatically and still run as the same process: connections they
// opened before are not covered until they are restarted.
func (a *App) preLockAlive() []string {
	var out []string
	for _, e := range a.svw.preLock {
		disp, path, _ := strings.Cut(e, "|")
		var pid int
		if i := strings.Index(disp, "(PID "); i >= 0 {
			fmt.Sscanf(disp[i:], "(PID %d)", &pid)
		}
		if pid == 0 {
			continue
		}
		if n, _ := winapi.ProcessName(pid); n != "" && strings.EqualFold(n, filepath.Base(path)) {
			out = append(out, disp)
		}
	}
	return out
}

// rememberLocks keeps the config's copy of the service's blocks and locks
// in step, and notices when they vanished with a service reinstall.
func (a *App) rememberLocks(c *svcproto.CanaryStatus) {
	w := &a.svw
	w.locked = c.Apps
	w.reapply, w.preLock, w.preLockUptime = c.Reapply, c.PreLockRunning, c.ReappliedUptime
	defer func() { w.sawDown, w.seenGood = false, true }()
	if len(c.Reapply) > 0 {
		return // Safe rules that ended with the service: "Reapply" handles those
	}
	if len(c.Apps) > 0 {
		w.restore = nil
		var mem []config.RememberedLock
		for _, ap := range c.Apps {
			k := "block"
			if ap.Kind == "proxy" {
				k = "proxy"
			}
			mem = append(mem, config.RememberedLock{Path: ap.Path, Kind: k, Endpoint: ap.Endpoint})
		}
		a.saveRemembered(mem, c.AppMode == "strict")
		return
	}
	mem := a.cfg.RememberedLocks
	switch {
	case len(mem) == 0:
		w.restore = nil
	case w.sawDown || !w.seenGood || time.Now().Before(w.keepMemUntil):
		// Gone across a reinstall/stop (or while CLUCKIFY was closed, or
		// during an uninstall started here): ask.
		w.restore = mem
	case len(w.restore) == 0:
		// The service ran the whole time and the last lock was removed:
		// the user did it, so forget.
		a.saveRemembered(nil, false)
	}
}

func (a *App) saveRemembered(mem []config.RememberedLock, strict bool) {
	if reflect.DeepEqual(mem, a.cfg.RememberedLocks) && strict == a.cfg.RememberedStrict {
		return
	}
	c := a.d.Store.Get()
	c.RememberedLocks, c.RememberedStrict = mem, strict
	if a.d.Store.Update(c) == nil {
		a.cfg.RememberedLocks, a.cfg.RememberedStrict = mem, strict
	}
}

func restoreLine(mem []config.RememberedLock) string {
	if len(mem) == 0 {
		return ""
	}
	var names []string
	for _, m := range mem {
		n := filepath.Base(m.Path)
		if m.Kind == "proxy" {
			n += " → " + m.Endpoint
		}
		names = append(names, n)
	}
	return fmt.Sprintf(i18n.T("svc.w.restore"), len(mem), strings.Join(names, ", "))
}

// restoreLocks puts the remembered blocks and locks back (one UAC prompt).
func (a *App) restoreLocks() {
	w := &a.svw
	if len(w.restore) == 0 {
		return
	}
	args := "app restore"
	if a.cfg.RememberedStrict {
		args += " --strict"
	}
	for _, m := range w.restore {
		args += ` "` + m.Kind + "|" + m.Endpoint + "|" + m.Path + `"`
	}
	a.svcElevated(svcproto.ServiceExe, args, "svc.restore.confirm")
	w.next = time.Time{} // look again soon
}

// forgetLocks drops the remembered list after the user said so.
func (a *App) forgetLocks() {
	if msgBox(a.hwnd, i18n.T("svc.forget.confirm"), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	a.svw.restore = nil
	a.saveRemembered(nil, false)
	a.tick()
}

// watchAckable reports whether the service keeps warnings that the user
// can acknowledge (a loss or an integrity event).
func (a *App) watchAckable() bool { return a.svw.lost != "" || a.svw.tamper != "" }

// lostText is the Safe Recovery loss in the user's language when the
// service reported it in structured form (programs + how), else its text.
func lostText(c *svcproto.CanaryStatus) string {
	if c == nil || c.Lost == "" {
		return ""
	}

	if len(c.LostApps) == 0 {
		return audit.TranslateEvent(c.Lost)
	}
	var names []string
	for _, p := range c.LostApps {
		names = append(names, filepath.Base(p))
	}
	key := "svc.lost.stop"
	if c.LostUnclean {
		key = "svc.lost.crash"
	}
	if audit.AllActiveAgain(c) {
		key = "svc.lost.again" // put back since: say so calmly, keep "Acknowledge"
	}
	return fmt.Sprintf(i18n.T(key), strings.Join(names, ", "), c.LostAt.Local().Format("15:04"))
}
