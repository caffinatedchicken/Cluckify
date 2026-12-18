//go:build windows

package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/appblock"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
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
	aBlock, aUnblock                 HWND
	apps                             []svcproto.AppStatus
	busy                             bool
	done                             chan svcResult
}

type svcResult struct {
	state svcclient.State
	resp  *svcproto.Response
	err   error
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
	p.uninstall = a.button(T("svc.uninstall"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "uninstall --pause", "svc.uninstall.confirm") })
	p.rec = a.button(T("svc.recover"), roleButton, func() { a.svcElevated(svcproto.RecoverExe, "--list --all --pause", "") })
	p.canary = a.label("", roleText)
	p.cSafe = a.button(T("svc.c.safe"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary safe --pause", "svc.c.safe.confirm") })
	p.cStrict = a.button(T("svc.c.strict"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary strict --pause", "svc.c.strict.confirm") })
	p.cRemove = a.button(T("svc.c.remove"), roleButton, func() { a.svcElevated(svcproto.ServiceExe, "canary remove --pause", "") })
	p.rRemove = a.button(T("svc.r.remove"), roleButton, func() { a.svcElevated(svcproto.RecoverExe, "--remove --pause", "svc.r.remove.confirm") })
	p.aBlock = a.button(T("svc.a.block"), roleButton, a.svcAppBlock)
	p.aUnblock = a.button(T("svc.a.unblock"), roleButton, a.svcAppUnblock)
}

// svcAppBlock lets the user pick one program and blocks it (stage C, Safe
// Recovery) through the elevated command line.
func (a *App) svcAppBlock() {
	T := i18n.T
	path, ok := fileDialogFilter(a.hwnd, false, T("svc.a.pick"), "", "Programs (*.exe)\x00*.exe\x00", "exe")
	if !ok {
		return
	}
	if msgBox(a.hwnd, fmt.Sprintf(T("svc.a.confirm"), path), version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	a.svcElevated(svcproto.ServiceExe, `app block "`+path+`" --pause`, "")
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
	for _, b := range []HWND{p.aBlock, p.aUnblock} {
		move(b, bx, y+S(310), S(220), S(30))
		bx += S(228)
	}
	ly := y + S(350)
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
		setText(p.state, fmt.Sprintf(T("svc.st.running"), st.ServiceVersion, r.resp.Stage))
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
	for _, ap := range c.Apps {
		parts = append(parts, fmt.Sprintf(T("svc.a.line"), filepath.Base(ap.Path), ap.Present, ap.Expected))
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
	if c.Error != "" {
		parts = append(parts, T("err")+": "+c.Error)
	} else if c.LastEvent != "" && c.Lost == "" {
		parts = append(parts, T("svc.c.last")+" "+c.LastEvent)
	}
	return strings.Join(parts, " · ")
}

// --- watchdog ---------------------------------------------------------------

// svcWatch keeps an eye on program blocks while CLUCKIFY runs: if the
// service disappears while programs are blocked, or the service reports a
// Safe Recovery loss, the user is told at once (one notice per event) and a
// line stays on the dashboard. Called from tick; the query runs in the
// background so the window never waits for it.
type svcWatch struct {
	next    time.Time
	busy    bool
	done    chan svcResult
	apps    []string // programs blocked (from the service journal)
	journal *appblock.List
	lost    string // unacknowledged loss reported by the service
	gone    bool   // service stopped while programs were blocked
	shown   string // last announced event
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
		}
		w.done <- r
	}()
}

func (a *App) watchResult(r svcResult) {
	T := i18n.T
	w := &a.svw
	switch {
	case r.state == svcclient.NotInstalled:
		w.apps, w.lost, w.gone = nil, "", false
	case r.state != svcclient.Running:
		// The journal still lists the programs the service had blocked
		// (it is only cleared at the next service start), so this works
		// even if the service died before we ever asked it.
		w.apps = w.apps[:0]
		for _, p := range w.journal.Paths() {
			w.apps = append(w.apps, filepath.Base(p))
		}
		w.gone = len(w.apps) > 0
	case r.err == nil && r.resp != nil && r.resp.Status != nil && r.resp.Status.Canary != nil:
		c := r.resp.Status.Canary
		w.apps = w.apps[:0]
		for _, ap := range c.Apps {
			w.apps = append(w.apps, filepath.Base(ap.Path))
		}
		w.lost, w.gone = lostText(c), false
	}
	ev := ""
	switch {
	case w.gone:
		ev = "gone:" + strings.Join(w.apps, ",")
	case w.lost != "":
		ev = "lost:" + w.lost
	}
	if ev != "" && ev != w.shown && a.cfg.UI.Notify() != config.NotifyOff {
		if w.gone {
			a.balloon(T("svc.w.gone.title"), fmt.Sprintf(T("svc.w.gone"), strings.Join(w.apps, ", ")), true)
		} else {
			a.balloon(T("svc.w.lost.title"), w.lost, true)
		}
	}
	w.shown = ev
}

// watchLines returns the dashboard lines for the watchdog.
func (a *App) watchLines() []string {
	w := &a.svw
	switch {
	case w.gone:
		return []string{fmt.Sprintf(i18n.T("svc.w.gone"), strings.Join(w.apps, ", "))}
	case w.lost != "":
		return []string{w.lost}
	}
	return nil
}

// lostText is the Safe Recovery loss in the user's language when the
// service reported it in structured form (programs + how), else its text.
func lostText(c *svcproto.CanaryStatus) string {
	if c == nil || c.Lost == "" {
		return ""
	}
	if len(c.LostApps) == 0 {
		return c.Lost
	}
	var names []string
	for _, p := range c.LostApps {
		names = append(names, filepath.Base(p))
	}
	key := "svc.lost.stop"
	if c.LostUnclean {
		key = "svc.lost.crash"
	}
	return fmt.Sprintf(i18n.T(key), strings.Join(names, ", "), c.LostAt.Local().Format("15:04"))
}
