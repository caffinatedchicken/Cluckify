//go:build windows

package gui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/audit"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
)

// auditPage holds the controls of the "Self-test" page.
type auditPage struct {
	note, summary HWND
	run, dnsCheck HWND
	list          *vlist
	rows          []audit.Result
	running       bool
	done          chan []audit.Result
	lastRun       time.Time
}

func (a *App) buildAudit() {
	T := i18n.T
	p := &a.au
	p.done = make(chan []audit.Result, 1)
	p.note = a.label(T("audit.note"), roleMuted)
	p.run = a.button(T("audit.run"), rolePrimary, a.auditRun)
	p.dnsCheck = a.check(T("audit.dns"), nil)
	p.summary = a.label(T("audit.never"), roleText)
	p.list = a.list([]colDef{{"col.endpoint", 210}, {"col.check", 200}, {"col.result", 150}, {"col.reason", 620}},
		a.auditCell, a.auditColor, func(r int) string {
			if r < len(p.rows) {
				return p.rows[r].Endpoint + p.rows[r].Check + p.rows[r].Detail
			}
			return ""
		})
}

func (a *App) layoutAudit(x0, y, cw, ch int) {
	S := a.S
	p := &a.au
	move(p.note, x0, y, cw, S(62))
	move(p.run, x0, y+S(68), S(200), S(36))
	move(p.dnsCheck, x0+S(215), y+S(74), max(cw-S(215), S(200)), S(24))
	move(p.summary, x0, y+S(114), cw, S(24))
	move(p.list.h, x0, y+S(144), cw, ch-S(144))
}

func (a *App) auditRun() {
	p := &a.au
	if p.running {
		return
	}
	p.running = true
	enable(p.run, false)
	setText(p.summary, i18n.T("audit.running"))
	a.refreshSys(true) // fresh "bypasses proxy" count
	hd := 0
	for _, r := range a.cfg.HardDeny {
		if r.Enabled {
			hd++
		}
	}
	opt := audit.Options{TestDNS: checked(p.dnsCheck), Bypass: a.bypassCount, HardDeny: hd,
		Ban: gateway.BanSettings(a.cfg.Ban)}
	snaps := a.d.Gateway.Snapshots()
	mon := a.d.Mon
	ch := p.done
	go func() {
		opt.Service = queryServiceInfo()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		ch <- audit.Run(ctx, snaps, mon, opt)
	}()
}

// pollAudit picks up finished audit runs (called from tick).
func (a *App) pollAudit() {
	p := &a.au
	select {
	case rs := <-p.done:
		p.running = false
		p.lastRun = time.Now()
		enable(p.run, true)
		a.update(p.list, func() int { p.rows = rs; return len(rs) })
		var v, sim, un, as, np, f int
		for _, r := range rs {
			switch r.Level {
			case audit.Verified:
				v++
			case audit.Simulated:
				sim++
			case audit.Unstable:
				un++
			case audit.Assumed:
				as++
			case audit.NotProtected:
				np++
			case audit.Failed:
				f++
			}
		}
		setText(p.summary, fmt.Sprintf(i18n.T("audit.summary"), p.lastRun.Format("15:04:05"), v, sim, un, as, np, f))
		switch {
		case f > 0:
			a.roles[p.summary] = roleBad
		case np > 0 || un > 0:
			a.roles[p.summary] = roleAccent
		default:
			a.roles[p.summary] = roleGood
		}
		pInvalidateRect.Call(p.summary, 0, 1)
	default:
	}
}

func levelText(l audit.Level) string { return i18n.T("lvl." + string(l)) }

func (a *App) auditCell(r, c int) string {
	p := &a.au
	if r >= len(p.rows) {
		return ""
	}
	x := p.rows[r]
	switch c {
	case 0:
		return x.Endpoint
	case 1:
		return x.Check
	case 2:
		return levelText(x.Level)
	case 3:
		return x.Detail
	}
	return ""
}

func (a *App) auditColor(r int) (COLORREF, bool) {
	p := &a.au
	if r >= len(p.rows) {
		return 0, false
	}
	switch p.rows[r].Level {
	case audit.Verified, audit.Simulated:
		return a.pal.good, true
	case audit.Unstable:
		return a.pal.accent, true
	case audit.Failed:
		return a.pal.bad, true
	case audit.NotProtected:
		return a.pal.accent, true
	case audit.Assumed, audit.Info:
		return a.pal.muted, true
	}
	return 0, false
}

// queryServiceInfo asks the optional WFP service for the audit.
func queryServiceInfo() *audit.ServiceInfo {
	st, _ := svcclient.ServiceState()
	si := &audit.ServiceInfo{Installed: st != svcclient.NotInstalled, Running: st == svcclient.Running}
	if !si.Running {
		return si
	}
	resp, err := svcclient.Query(svcproto.OpStatus)
	if err != nil {
		si.Err = err.Error()
		return si
	}
	si.Stage = resp.Stage
	si.Canary = resp.Status.Canary
	if w := resp.Status.WFP; w != nil {
		si.CluckifyObjects = w.CluckifyObjects
		si.ProtonVPN = w.Has(svcproto.KindProtonVPN)
	} else {
		si.Err = strings.Join(resp.Status.Errors, "; ")
	}
	return si
}
