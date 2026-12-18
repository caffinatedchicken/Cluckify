//go:build windows

package gui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/ban"
	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/notify"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

// protectPage holds the controls of the "Protection" page: HARD DENY rules
// (all endpoints) and CLUCKBAN (quarantine).
type protectPage struct {
	hdTitle, hdNote                  HWND
	hdList                           *vlist
	hdLbls                           []HWND
	hdHost, hdPorts, hdApp, hdNoteE  HWND
	hdAdd, hdToggle, hdRemove        HWND
	hdRows                           []rules.Rule
	banTitle, banNote, banOn         HWND
	banLbls                          []HWND
	banThr, banWin, banMin, banFlood HWND
	banWhite, banApply, banSaved     HWND
	banShared                        HWND
	qList                            *vlist
	qRows                            []ban.Entry
	qRelease, qReleaseWhite          HWND
}

func (a *App) buildProtect() {
	T := i18n.T
	p := &a.pp
	p.hdTitle = a.label(T("hd.title"), roleText)
	p.hdNote = a.label(T("hd.note"), roleMuted)
	p.hdList = a.list([]colDef{{"col.on", 40}, {"col.host", 240}, {"col.ports", 110}, {"col.app", 160}, {"col.hits", 70}, {"col.note", 300}},
		a.hdCell, nil, func(r int) string {
			if r < len(p.hdRows) {
				return p.hdRows[r].ID
			}
			return ""
		})
	for _, k := range []string{"col.host", "col.ports", "col.app", "col.note"} {
		p.hdLbls = append(p.hdLbls, a.label(T(k), roleMuted))
	}
	p.hdHost = a.edit("", 0)
	p.hdPorts = a.edit("", 0)
	p.hdApp = a.edit("", 0)
	p.hdNoteE = a.edit("", 0)
	p.hdAdd = a.button(T("hd.add"), roleDanger, a.hdAddRule)
	p.hdToggle = a.button(T("btn.toggle"), roleButton, a.hdToggleRule)
	p.hdRemove = a.button(T("btn.remove"), roleButton, a.hdRemoveRule)

	p.banTitle = a.label(T("ban.title"), roleText)
	p.banNote = a.label(T("ban.note"), roleMuted)
	p.banOn = a.check(T("ban.on"), nil)
	for _, k := range []string{"ban.thr", "ban.win", "ban.min", "ban.flood", "ban.white"} {
		p.banLbls = append(p.banLbls, a.label(T(k), roleMuted))
	}
	p.banThr = a.edit("", ES_NUMBER)
	p.banWin = a.edit("", ES_NUMBER)
	p.banMin = a.edit("", ES_NUMBER)
	p.banFlood = a.edit("", ES_NUMBER)
	p.banWhite = a.edit("", 0)
	p.banShared = a.check(T("ban.shared"), nil)
	p.banApply = a.button(T("btn.apply"), rolePrimary, a.banApplySettings)
	p.banSaved = a.label("", roleGood)
	p.qList = a.list([]colDef{{"col.app", 160}, {"col.status", 110}, {"ban.col.since", 80}, {"ban.col.until", 80}, {"ban.col.count", 90}, {"col.reason", 640}},
		a.qCell, func(r int) (COLORREF, bool) {
			if r < len(p.qRows) && !p.qRows[r].Blocking {
				return a.pal.accent, true
			}
			return a.pal.bad, true
		}, func(r int) string {
			if r < len(p.qRows) {
				return p.qRows[r].App
			}
			return ""
		})
	p.qRelease = a.button(T("ban.release"), rolePrimary, func() { a.banRelease(false) })
	p.qReleaseWhite = a.button(T("ban.releasewhite"), roleButton, func() { a.banRelease(true) })
}

func (a *App) layoutProtect(x0, y, cw, ch int) {
	S := a.S
	p := &a.pp
	rowH := S(26)
	half := (ch - S(20)) / 2

	// HARD DENY (top half).
	move(p.hdTitle, x0, y, cw, rowH)
	move(p.hdNote, x0, y+S(26), cw, S(40))
	formH := S(96)
	lh := half - S(70) - formH
	move(p.hdList.h, x0, y+S(70), cw, max(lh, S(60)))
	fy := y + S(70) + max(lh, S(60)) + S(8)
	widths := []int{240, 110, 160, 240}
	ctrls := []HWND{p.hdHost, p.hdPorts, p.hdApp, p.hdNoteE}
	fx := x0
	for i, w := range widths {
		move(p.hdLbls[i], fx, fy, S(w), S(20))
		move(ctrls[i], fx, fy+S(22), S(w), rowH)
		fx += S(w) + S(8)
	}
	move(p.hdAdd, fx, fy+S(20), S(190), S(30))
	move(p.hdToggle, x0, fy+S(56), S(150), S(30))
	move(p.hdRemove, x0+S(158), fy+S(56), S(150), S(30))

	// CLUCKBAN (bottom half).
	by := y + half + S(20)
	move(p.banTitle, x0, by, cw, rowH)
	move(p.banNote, x0, by+S(26), cw, S(40))
	by += S(70)
	move(p.banOn, x0, by, S(420), rowH)
	bx := x0 + S(430)
	small := []HWND{p.banThr, p.banWin, p.banMin, p.banFlood}
	for i, e := range small {
		move(p.banLbls[i], bx, by-S(20), S(120), S(20))
		move(e, bx, by, S(110), rowH)
		bx += S(122)
	}
	by += S(34)
	move(p.banLbls[4], x0, by+S(4), S(300), rowH)
	move(p.banWhite, x0+S(305), by, S(380), rowH)
	move(p.banApply, x0+S(700), by-S(2), S(160), S(30))
	move(p.banSaved, x0+S(870), by+S(4), S(300), rowH)
	by += S(34)
	move(p.banShared, x0, by, cw, rowH)
	by += S(34)
	qh := y + ch - by - S(42)
	move(p.qList.h, x0, by, cw, max(qh, S(60)))
	move(p.qRelease, x0, by+max(qh, S(60))+S(8), S(180), S(30))
	move(p.qReleaseWhite, x0+S(190), by+max(qh, S(60))+S(8), S(260), S(30))
}

func (a *App) refreshProtect() {
	p := &a.pp
	a.update(p.hdList, func() int {
		p.hdRows = append(p.hdRows[:0], a.cfg.HardDeny...)
		return len(p.hdRows)
	})
	b := a.cfg.Ban
	setChecked(p.banOn, b.Enabled)
	def := func(v, d int) string {
		if v <= 0 {
			v = d
		}
		return strconv.Itoa(v)
	}
	setText(p.banThr, def(b.Threshold, ban.DefaultThreshold))
	setText(p.banWin, def(b.WindowSec, int(ban.DefaultWindow.Seconds())))
	setText(p.banMin, def(b.Minutes, int(ban.DefaultDuration.Minutes())))
	setText(p.banFlood, strconv.Itoa(b.FloodPer10s))
	setText(p.banWhite, strings.Join(b.Whitelist, ", "))
	setChecked(p.banShared, b.QuarantineShared)
	a.refreshQuarantine()
}

func (a *App) refreshQuarantine() {
	p := &a.pp
	a.update(p.qList, func() int {
		p.qRows = a.d.Gateway.Ban.List()
		return len(p.qRows)
	})
}

func (a *App) hdCell(r, c int) string {
	p := &a.pp
	if r >= len(p.hdRows) {
		return ""
	}
	x := p.hdRows[r]
	switch c {
	case 0:
		if x.Enabled {
			return "✓"
		}
		return "—"
	case 1:
		if x.Host == "" {
			return "*"
		}
		return x.Host
	case 2:
		return x.Ports
	case 3:
		return x.App
	case 4:
		return fmt.Sprint(a.d.Gateway.HardDeny().Hits(x.ID))
	case 5:
		return x.Note
	}
	return ""
}

func (a *App) qCell(r, c int) string {
	p := &a.pp
	if r >= len(p.qRows) {
		return ""
	}
	x := p.qRows[r]
	switch c {
	case 0:
		return x.App
	case 1:
		if x.Blocking {
			return i18n.T("ban.st.block")
		}
		return i18n.T("ban.st.warn")
	case 2:
		return x.Since.Local().Format("15:04:05")
	case 3:
		return x.Until.Local().Format("15:04:05")
	case 4:
		return strconv.Itoa(x.Count)
	case 5:
		return banDetail(x)
	}
	return ""
}

// banDetail explains a quarantine or warning in the UI language.
func banDetail(e ban.Entry) string {
	k := "ban.detail.block"
	if !e.Blocking {
		k = "ban.detail.warn"
	}
	return fmt.Sprintf(i18n.T(k), e.Count, int(e.Window.Seconds()), i18n.T("ban.kind."+string(e.Kind)), e.Last)
}

// banEventText turns a CLUCKBAN event ("app: reason") into localized text.
func (a *App) banEventText(msg string) string {
	app, _, _ := strings.Cut(msg, ": ")
	for _, e := range a.d.Gateway.Ban.List() {
		if strings.EqualFold(e.App, app) {
			return e.App + " – " + banDetail(e)
		}
	}
	return msg
}

// addHardDeny adds a HARD DENY rule after confirmation.
func (a *App) addHardDeny(r rules.Rule) {
	what := r.Host
	if r.Ports != "" {
		what += " :" + r.Ports
	}
	if r.App != "" {
		what += " (" + r.App + ")"
	}
	if msgBox(a.hwnd, fmt.Sprintf(i18n.T("hd.confirm"), strings.TrimSpace(what)), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		return
	}
	if _, err := a.cfg.AddHardDeny(r); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	if a.save() {
		a.refreshProtect()
		a.notify(notify.Info, "hd.added", i18n.T("hd.added"), strings.TrimSpace(what), false)
	}
}

func (a *App) hdAddRule() {
	p := &a.pp
	r := rules.Rule{Host: strings.TrimSpace(getText(p.hdHost)), Ports: strings.TrimSpace(getText(p.hdPorts)),
		App: strings.TrimSpace(getText(p.hdApp)), Note: strings.TrimSpace(getText(p.hdNoteE))}
	before := len(a.cfg.HardDeny)
	a.addHardDeny(r)
	if len(a.cfg.HardDeny) > before {
		for _, h := range []HWND{p.hdHost, p.hdPorts, p.hdApp, p.hdNoteE} {
			setText(h, "")
		}
	}
}

func (a *App) hdSelected() int {
	p := &a.pp
	i := selIndex(p.hdList.h)
	if i < 0 || i >= len(p.hdRows) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return -1
	}
	for j := range a.cfg.HardDeny {
		if a.cfg.HardDeny[j].ID == p.hdRows[i].ID {
			return j
		}
	}
	return -1
}

func (a *App) hdToggleRule() {
	if j := a.hdSelected(); j >= 0 {
		a.cfg.HardDeny[j].Enabled = !a.cfg.HardDeny[j].Enabled
		if a.save() {
			a.refreshProtect()
		}
	}
}

func (a *App) hdRemoveRule() {
	if j := a.hdSelected(); j >= 0 {
		a.cfg.HardDeny = append(a.cfg.HardDeny[:j], a.cfg.HardDeny[j+1:]...)
		if a.save() {
			a.refreshProtect()
		}
	}
}

func (a *App) banApplySettings() {
	p := &a.pp
	num := func(h HWND) int { n, _ := strconv.Atoi(strings.TrimSpace(getText(h))); return n }
	var white []string
	for _, w := range strings.Split(getText(p.banWhite), ",") {
		if w = strings.TrimSpace(w); w != "" {
			white = append(white, w)
		}
	}
	b := config.Ban{Enabled: checked(p.banOn), Threshold: num(p.banThr), WindowSec: num(p.banWin),
		Minutes: num(p.banMin), FloodPer10s: num(p.banFlood), Whitelist: white, QuarantineShared: checked(p.banShared)}
	if b.QuarantineShared && !a.cfg.Ban.QuarantineShared &&
		msgBox(a.hwnd, i18n.T("ban.shared.confirm"), version.Name, MB_YESNO|MB_ICONWARNING) != IDYES {
		setChecked(p.banShared, false)
		return
	}
	if err := b.Validate(); err != nil {
		msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
		return
	}
	a.cfg.Ban = b
	if a.save() {
		setText(p.banSaved, i18n.T("saved"))
		a.refreshProtect()
	}
}

func (a *App) banRelease(whitelist bool) {
	p := &a.pp
	i := selIndex(p.qList.h)
	if i < 0 || i >= len(p.qRows) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return
	}
	app := p.qRows[i].App
	a.d.Gateway.Ban.Release(app)
	if whitelist {
		found := false
		for _, w := range a.cfg.Ban.Whitelist {
			if strings.EqualFold(w, app) {
				found = true
			}
		}
		if !found {
			a.cfg.Ban.Whitelist = append(a.cfg.Ban.Whitelist, app)
			a.save()
		}
		a.refreshProtect()
	}
	a.refreshQuarantine()
	a.notify(notify.Info, "ban.released", i18n.T("ban.released"), app, false)
}
