//go:build windows

package gui

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

type listResult struct {
	id  string
	ver *filter.Version
	err error
}

// listsPage holds the controls of the "Blocklists" page.
type listsPage struct {
	note                      HWND
	list                      *vlist
	sugLbl, sug, sugAdd       HWND
	ownLbl, ownName, ownURL   HWND
	ownAdd, ownImport         HWND
	profLbl, prof, profToggle HWND
	btns                      []HWND
	rows                      []config.BlockList
	selected                  string
	busy                      map[string]string // id → status text while updating / last error
	results                   chan listResult
	profNames                 []string
}

func (a *App) buildLists() {
	T := i18n.T
	p := &a.lp
	p.busy = map[string]string{}
	p.results = make(chan listResult, 8)
	p.note = a.label(T("lists.note"), roleMuted)
	p.list = a.list([]colDef{{"col.name", 190}, {"col.on", 40}, {"col.entries", 80}, {"col.updated", 235},
		{"col.sha", 110}, {"col.usedby", 160}, {"col.status", 150}, {"col.source", 260}, {"col.license", 220}},
		a.listCell, a.listColor, func(r int) string {
			if r < len(p.rows) {
				return p.rows[r].ID
			}
			return ""
		})
	p.list.onSelect = func(r int) {
		if r >= 0 && r < len(p.rows) {
			p.selected = p.rows[r].ID
		}
	}
	p.sugLbl = a.label(T("lists.suggested"), roleMuted)
	var names []string
	for _, s := range filter.Catalog {
		names = append(names, s.Name+" – "+s.Notes)
	}
	p.sug = a.combo(names, 0, nil)
	p.sugAdd = a.button(T("lists.addsug"), rolePrimary, a.listAddSuggested)
	p.ownLbl = a.label(T("lists.own"), roleMuted)
	p.ownName = a.edit("", 0)
	p.ownURL = a.edit("https://", 0)
	p.ownAdd = a.button(T("lists.addurl"), roleButton, a.listAddURL)
	p.ownImport = a.button(T("lists.import"), roleButton, a.listImport)
	p.profLbl = a.label(T("lists.profile"), roleMuted)
	p.prof = a.combo(nil, -1, nil)
	p.profToggle = a.button(T("lists.toggleprof"), roleButton, a.listToggleProfile)
	p.btns = []HWND{
		a.button(T("lists.update"), rolePrimary, a.listUpdateSelected),
		a.button(T("lists.updateall"), roleButton, a.listUpdateAll),
		a.button(T("lists.rollback"), roleButton, a.listRollback),
		a.button(T("btn.toggle"), roleButton, a.listToggleEnabled),
		a.button(T("btn.remove"), roleDanger, a.listRemove),
	}
}

func (a *App) layoutLists(x0, y, cw, ch int) {
	S := a.S
	p := &a.lp
	rowH := S(26)
	noteH := S(64) // three lines: it was cut after two (rc.4 check)
	move(p.note, x0, y, cw, noteH)
	top := y + noteH + S(8)
	// The profile row sits next to the buttons when there is room, otherwise
	// on its own line below them (it was pushed off the page in narrow windows).
	btnW := len(p.btns) * S(158)
	profW := S(10) + S(120) + S(210) + S(170)
	ownLine := btnW+profW > cw
	formH := S(160)
	if ownLine {
		formH += S(44)
	}
	lh := ch - (top - y) - formH
	move(p.list.h, x0, top, cw, lh)
	fy := top + lh + S(12)
	bx := x0
	for _, b := range p.btns {
		move(b, bx, fy, S(150), S(32))
		bx += S(158)
	}
	px := bx
	if ownLine {
		fy += S(44)
		px = x0 - S(10)
	}
	move(p.profLbl, px+S(10), fy+S(6), S(120), rowH)
	move(p.prof, px+S(130), fy+S(2), S(200), S(260))
	move(p.profToggle, px+S(340), fy, S(170), S(32))
	fy += S(44)
	move(p.sugLbl, x0, fy+S(4), S(150), rowH)
	move(p.sug, x0+S(155), fy, S(420), S(200))
	move(p.sugAdd, x0+S(585), fy-S(2), S(190), S(30))
	fy += S(40)
	move(p.ownLbl, x0, fy+S(4), S(150), rowH)
	move(p.ownName, x0+S(155), fy, S(160), rowH)
	move(p.ownURL, x0+S(325), fy, S(250), rowH)
	move(p.ownAdd, x0+S(585), fy-S(2), S(190), S(30))
	move(p.ownImport, x0+S(785), fy-S(2), S(170), S(30))
}

func (a *App) refreshLists() {
	p := &a.lp
	a.update(p.list, func() int {
		p.rows = append(p.rows[:0], a.cfg.Lists...)
		return len(p.rows)
	})
	if p.selected == "" && len(p.rows) > 0 {
		p.selected = p.rows[0].ID
		setSel(p.list.h, 0)
	}
	p.profNames = p.profNames[:0]
	sel := 0
	for i, pr := range a.cfg.Profiles {
		p.profNames = append(p.profNames, pr.Name)
		if pr.Name == a.cfg.ActiveProfile {
			sel = i
		}
	}
	if comboSel(p.prof) < 0 || comboSel(p.prof) >= len(p.profNames) {
		comboSet(p.prof, p.profNames, sel)
	}
}

func (a *App) listCell(r, c int) string {
	p := &a.lp
	if r >= len(p.rows) {
		return ""
	}
	T := i18n.T
	l := p.rows[r]
	info := a.d.Lists.Info(l.ID)
	cur := info.CurrentVersion()
	switch c {
	case 0:
		return l.Name
	case 1:
		if l.Enabled {
			return "✓"
		}
		return "—"
	case 2:
		if cur == nil {
			return "—"
		}
		return fmt.Sprint(cur.Entries)
	case 3:
		if cur == nil {
			return "—"
		}
		s := cur.Fetched.Local().Format("2006-01-02 15:04")
		last := cur.Fetched
		if cur.Checked.After(last) {
			last = cur.Checked // a later check found the same content
		}
		s += " · " + ago(time.Since(last))
		if info.Current > 0 {
			s += " (" + T("lists.rolledback") + ")"
		}
		return s
	case 4:
		if cur == nil {
			return "—"
		}
		return cur.SHA256[:12] + "…"
	case 5:
		return strings.Join(a.cfg.ProfilesUsingList(l.ID), ", ")
	case 6:
		if s, ok := p.busy[l.ID]; ok {
			return s
		}
		switch {
		case cur == nil:
			return T("lists.notdownloaded")
		case !l.Enabled:
			return T("ep.st.disabled")
		}
		return T("lists.active")
	case 7:
		if l.URL != "" {
			return l.URL
		}
		if cur != nil {
			return cur.Source
		}
		return ""
	case 8:
		return l.License
	}
	return ""
}

func (a *App) listColor(r int) (COLORREF, bool) {
	p := &a.lp
	if r >= len(p.rows) {
		return 0, false
	}
	l := p.rows[r]
	if s, ok := p.busy[l.ID]; ok && strings.HasPrefix(s, i18n.T("err")) {
		return a.pal.bad, true
	}
	switch {
	case !l.Enabled:
		return a.pal.muted, true
	case a.d.Lists.Info(l.ID).CurrentVersion() == nil:
		return a.pal.accent, true
	}
	return a.pal.good, true
}

func (a *App) listSelected() *config.BlockList {
	l := a.cfg.List(a.lp.selected)
	if l == nil {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
	}
	return l
}

// listStartUpdate downloads in the background; the result is picked up by tick().
func (a *App) listStartUpdate(id, rawURL string) {
	if _, busy := a.lp.busy[id]; busy && a.lp.busy[id] == i18n.T("lists.updating") {
		return
	}
	a.lp.busy[id] = i18n.T("lists.updating")
	ch := a.lp.results
	m := a.d.Lists
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		v, err := m.Update(ctx, id, rawURL)
		ch <- listResult{id, v, err}
	}()
	a.refreshLists()
}

// pollLists handles finished downloads (called from tick on the UI thread).
func (a *App) pollLists() {
	for {
		select {
		case r := <-a.lp.results:
			name := r.id
			if l := a.cfg.List(r.id); l != nil {
				name = l.Name
			}
			if r.err != nil {
				a.lp.busy[r.id] = i18n.T("err") + ": " + r.err.Error()
				a.notify(notify.Security, "listerr:"+r.id, name, i18n.T("err")+": "+r.err.Error(), true)
			} else {
				delete(a.lp.busy, r.id)
				if r.ver.Unchanged { // nothing new: no swap, rollback versions kept
					a.notify(notify.Info, "listok:"+r.id, name, i18n.T("lists.unchanged"), false)
				} else {
					a.applyRuntime() // swap the new set into every profile using it
					a.notify(notify.Info, "listok:"+r.id, name, fmt.Sprintf(i18n.T("lists.updated"), r.ver.Entries, r.ver.SHA256[:12]), false)
				}
			}
			if a.page == pgLists {
				a.refreshLists()
			}
		default:
			return
		}
	}
}

func (a *App) listAddSuggested() {
	i := comboSel(a.lp.sug)
	if i < 0 || i >= len(filter.Catalog) {
		return
	}
	s := filter.Catalog[i]
	if a.cfg.List(s.ID) != nil {
		msgBox(a.hwnd, i18n.T("lists.exists"), version.Name, MB_ICONINFO)
		return
	}
	host := s.URL
	if u, err := url.Parse(s.URL); err == nil {
		host = u.Host
	}
	msg := fmt.Sprintf(i18n.T("lists.confirm"), s.Name, s.Notes, s.License, s.URL, host, a.cfg.ActiveProfile)
	if msgBox(a.hwnd, msg, version.Name, MB_YESNO|MB_ICONINFO) != IDYES {
		return
	}
	l := a.cfg.AddList(s.ID, config.BlockList{Name: s.Name, URL: s.URL, License: s.License, Enabled: true})
	a.cfg.ToggleProfileList(a.cfg.ActiveProfile, l.ID)
	a.lp.selected = l.ID
	if a.save() {
		a.listStartUpdate(l.ID, l.URL)
	}
}

func (a *App) listAddURL() {
	name := strings.TrimSpace(getText(a.lp.ownName))
	raw := strings.TrimSpace(getText(a.lp.ownURL))
	if name == "" {
		name = raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		msgBox(a.hwnd, i18n.T("lists.badurl"), i18n.T("err"), MB_ICONERROR)
		return
	}
	if msgBox(a.hwnd, fmt.Sprintf(i18n.T("lists.confirmown"), raw, u.Host, a.cfg.ActiveProfile), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	l := a.cfg.AddList(name, config.BlockList{Name: name, URL: raw, License: i18n.T("lists.licenseown"), Enabled: true})
	a.cfg.ToggleProfileList(a.cfg.ActiveProfile, l.ID)
	a.lp.selected = l.ID
	if a.save() {
		setText(a.lp.ownName, "")
		setText(a.lp.ownURL, "https://")
		a.listStartUpdate(l.ID, l.URL)
	}
}

func (a *App) listImport() {
	path, ok := fileDialogFilter(a.hwnd, false, i18n.T("lists.import"), "", "Blocklist (*.txt;*.hosts;*.list)\x00*.txt;*.hosts;*.list\x00All files (*.*)\x00*.*\x00", "txt")
	if !ok {
		return
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	l := a.cfg.AddList(name, config.BlockList{Name: name, License: i18n.T("lists.licenseown"), Enabled: true})
	if _, err := a.d.Lists.ImportFile(l.ID, path); err != nil {
		a.cfg.RemoveList(l.ID)
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	a.cfg.ToggleProfileList(a.cfg.ActiveProfile, l.ID)
	a.lp.selected = l.ID
	if a.save() {
		a.refreshLists()
	}
}

func (a *App) listUpdateSelected() {
	l := a.listSelected()
	if l == nil {
		return
	}
	if l.URL == "" {
		msgBox(a.hwnd, i18n.T("lists.nourl"), version.Name, MB_ICONINFO)
		return
	}
	a.listStartUpdate(l.ID, l.URL)
}

// listUpdateAll updates every enabled list that has a download address.
func (a *App) listUpdateAll() {
	n := 0
	for _, l := range a.lp.rows {
		if l.Enabled && l.URL != "" {
			a.listStartUpdate(l.ID, l.URL)
			n++
		}
	}
	if n == 0 {
		msgBox(a.hwnd, i18n.T("lists.updateall.none"), version.Name, MB_ICONINFO)
	}
	a.refreshLists()
}

// ago is a short "how old" text: "3 min", "5 t", "12 dage".
func ago(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf(i18n.T("ago.min"), max(int(d.Minutes()), 0))
	case d < 48*time.Hour:
		return fmt.Sprintf(i18n.T("ago.h"), int(d.Hours()))
	}
	return fmt.Sprintf(i18n.T("ago.d"), int(d.Hours()/24))
}

func (a *App) listRollback() {
	l := a.listSelected()
	if l == nil {
		return
	}
	v, err := a.d.Lists.Rollback(l.ID)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONINFO)
		return
	}
	a.applyRuntime()
	a.notify(notify.Info, "listrb:"+l.ID, l.Name, fmt.Sprintf(i18n.T("lists.rolledbackto"), v.Fetched.Local().Format("2006-01-02 15:04"), v.Entries), false)
	a.refreshLists()
}

func (a *App) listToggleEnabled() {
	l := a.listSelected()
	if l == nil {
		return
	}
	l.Enabled = !l.Enabled
	if a.save() {
		a.refreshLists()
	}
}

func (a *App) listRemove() {
	l := a.listSelected()
	if l == nil {
		return
	}
	if msgBox(a.hwnd, fmt.Sprintf(i18n.T("lists.confirmremove"), l.Name), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	id := l.ID
	a.cfg.RemoveList(id)
	if a.save() {
		a.d.Lists.Remove(id)
		delete(a.lp.busy, id)
		a.lp.selected = ""
		a.refreshLists()
	}
}

func (a *App) listToggleProfile() {
	l := a.listSelected()
	if l == nil {
		return
	}
	i := comboSel(a.lp.prof)
	if i < 0 || i >= len(a.lp.profNames) {
		return
	}
	prof := a.lp.profNames[i]
	on, err := a.cfg.ToggleProfileList(prof, l.ID)
	if err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	if a.save() {
		key := "lists.removedfrom"
		if on {
			key = "lists.addedto"
		}
		a.notify(notify.Info, "listuse:"+l.ID, l.Name, fmt.Sprintf(i18n.T(key), prof), false)
		a.refreshLists()
	}
}
