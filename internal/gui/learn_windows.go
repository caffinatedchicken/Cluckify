//go:build windows

package gui

import (
	"fmt"
	"strconv"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/learn"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

// learnPage lists connections that only a profile's default policy decided
// (profiles with LEARNING on) and lets the user approve or deny them.
type learnPage struct {
	title, note, status                 HWND
	list                                *vlist
	rows                                []learn.Item
	gen                                 uint64
	once, session, always, deny, ignore HWND
	clear, clearSession                 HWND
}

func (a *App) buildLearn() {
	T := i18n.T
	p := &a.lp2
	p.title = a.label(T("learn.title"), roleText)
	p.note = a.label(T("learn.note"), roleMuted)
	p.status = a.label("", roleMuted)
	p.list = a.list([]colDef{{"col.status", 110}, {"learn.col.profile", 120}, {"col.app", 160}, {"col.host", 300}, {"col.ports", 70}, {"learn.col.count", 70}, {"learn.col.last", 90}},
		a.learnCell, func(r int) (COLORREF, bool) {
			if r < len(p.rows) && p.rows[r].Blocked {
				return a.pal.accent, true
			}
			return 0, false
		}, func(r int) string {
			if r < len(p.rows) {
				return p.rows[r].Key()
			}
			return ""
		})
	p.once = a.button(T("learn.once"), roleButton, func() { a.learnDecide("once") })
	p.session = a.button(T("learn.session"), roleButton, func() { a.learnDecide("session") })
	p.always = a.button(T("learn.always"), rolePrimary, func() { a.learnDecide("always") })
	p.deny = a.button(T("learn.deny"), roleDanger, func() { a.learnDecide("deny") })
	p.ignore = a.button(T("learn.ignore"), roleButton, func() { a.learnDecide("ignore") })
	p.clear = a.button(T("learn.clear"), roleButton, func() {
		a.d.Gateway.Learn.Clear("")
		a.refreshLearn(true)
	})
	p.clearSession = a.button(T("learn.clearsession"), roleButton, func() {
		a.d.Gateway.ClearSessionRules("")
		a.refreshLearn(true)
	})
}

func (a *App) layoutLearn(x0, y, cw, ch int) {
	S := a.S
	p := &a.lp2
	move(p.title, x0, y, cw, S(26))
	move(p.note, x0, y+S(26), cw, S(58))
	move(p.status, x0, y+S(86), cw, S(24))
	ly := y + S(114)
	lh := ch - (ly - y) - S(90)
	move(p.list.h, x0, ly, cw, max(lh, S(80)))
	by := ly + max(lh, S(80)) + S(8)
	bx := x0
	for _, b := range []HWND{p.once, p.session, p.always, p.deny, p.ignore} {
		move(b, bx, by, S(170), S(30))
		bx += S(178)
	}
	move(p.clear, x0, by+S(38), S(200), S(30))
	move(p.clearSession, x0+S(208), by+S(38), S(260), S(30))
}

func (a *App) refreshLearn(force bool) {
	p := &a.lp2
	g := a.d.Gateway.Learn.Gen()
	if !force && g == p.gen {
		return
	}
	p.gen = g
	a.update(p.list, func() int {
		p.rows = a.d.Gateway.Learn.List()
		return len(p.rows)
	})
	on, blocked, sess := 0, 0, 0
	for _, pr := range a.cfg.Profiles {
		if pr.Learning {
			on++
		}
		sess += len(a.d.Gateway.SessionRules(pr.Name))
	}
	for _, r := range p.rows {
		if r.Blocked {
			blocked++
		}
	}
	setText(p.status, fmt.Sprintf(i18n.T("learn.status"), on, len(p.rows), blocked, sess))
}

func (a *App) learnCell(r, c int) string {
	p := &a.lp2
	if r >= len(p.rows) {
		return ""
	}
	x := p.rows[r]
	switch c {
	case 0:
		if x.Blocked {
			return i18n.T("learn.st.blocked")
		}
		return i18n.T("learn.st.allowed")
	case 1:
		return x.Profile
	case 2:
		return x.App
	case 3:
		return x.Host
	case 4:
		return strconv.Itoa(x.Port)
	case 5:
		return strconv.Itoa(x.Count)
	case 6:
		return x.Last.Local().Format("15:04:05")
	}
	return ""
}

// learnDecide applies the user's decision to the selected item. Nothing is
// ever approved automatically.
func (a *App) learnDecide(how string) {
	p := &a.lp2
	i := selIndex(p.list.h)
	if i < 0 || i >= len(p.rows) {
		msgBox(a.hwnd, i18n.T("select.first"), version.Name, MB_ICONINFO)
		return
	}
	it := p.rows[i]
	prof := a.cfg.Profile(it.Profile)
	switch how {
	case "ignore":
	case "session":
		if err := a.d.Gateway.AddSessionRule(it.Profile, learn.RuleFor(it, rules.Allow)); err != nil {
			msgBox(a.hwnd, err.Error(), i18n.T("err"), MB_ICONERROR)
			return
		}
	default:
		if prof == nil {
			msgBox(a.hwnd, i18n.T("learn.noprofile"), i18n.T("err"), MB_ICONERROR)
			return
		}
		act := rules.Allow
		if how == "deny" {
			act = rules.Block
		}
		r := learn.RuleFor(it, act)
		r.ID = config.NewID()
		if how == "once" {
			exp := time.Now().Add(5 * time.Minute)
			r.Expires = &exp
		}
		prof.Rules = append(prof.Rules, r)
		if !a.save() {
			return
		}
	}
	a.d.Gateway.Learn.Remove(it)
	a.refreshLearn(true)
}
