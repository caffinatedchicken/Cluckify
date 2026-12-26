//go:build windows

package gui

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/audit"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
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
	si.Observed = observeLocked(si.Canary)
	if w := resp.Status.WFP; w != nil {
		si.CluckifyObjects = w.CluckifyObjects
		si.ProtonVPN = w.Has(svcproto.KindProtonVPN)
		si.HardLoopback = w.HardLoopback
		si.Redirectors, si.IdleRedirectors = w.RedirectorsRunning(winapi.RunningImages())
	} else {
		si.Err = strings.Join(resp.Status.Errors, "; ")
	}
	return si
}

// observeLocked returns what was observed for the programs that are locked
// to a CLUCKIFY port: the background observer's record (sampled every 5 s
// while CLUCKIFY runs, last 30 minutes) plus a few live samples now. Any
// established TCP connection to something other than the program's port is
// a bypass. nil = nothing could be observed.
func observeLocked(c *svcproto.CanaryStatus) map[string]audit.Observation {
	if c == nil {
		return nil
	}
	want := map[string]string{}
	for _, ap := range c.Apps {
		if ap.Kind == "proxy" {
			want[strings.ToLower(ap.Path)] = ap.Endpoint
		}
	}
	if len(want) == 0 {
		return nil
	}
	for i := 0; i < 8; i++ {
		if i > 0 {
			time.Sleep(400 * time.Millisecond)
		}
		lockObserver.sample(want)
	}
	return lockObserver.result(want)
}

// lockObs is the background record of locked programs' connections.
type lockObs struct {
	mu    sync.Mutex
	ok    bool
	paths map[int]string
	seen  map[string]time.Time            // connection id → last seen
	conns map[string]map[string]time.Time // path → remote → last seen
	alive map[string]time.Time            // path → last seen with any connection
}

var lockObserver = &lockObs{}

const lockObsWindow = 30 * time.Minute

// sample records one snapshot of Windows' TCP table for the wanted programs.
func (o *lockObs) sample(want map[string]string) {
	conns, err := winapi.Connections(false)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.paths == nil || len(o.paths) > 4096 {
		o.paths, o.seen = map[int]string{}, map[string]time.Time{}
	}
	if o.conns == nil {
		o.conns, o.alive = map[string]map[string]time.Time{}, map[string]time.Time{}
	}
	o.ok = true
	now := time.Now()
	// Who owns each end, so a loopback connection can be traced to its peer.
	owner := make(map[string]int, len(conns))
	for _, e := range conns {
		if e.RemoteIP == nil {
			continue
		}
		owner[net.JoinHostPort(e.LocalIP.String(), strconv.Itoa(e.LocalPort))+"|"+net.JoinHostPort(e.RemoteIP.String(), strconv.Itoa(e.RemotePort))] = e.PID
	}
	for _, e := range conns {
		p, ok := o.paths[e.PID]
		if !ok {
			_, p = winapi.ProcessName(e.PID)
			p = strings.ToLower(p)
			o.paths[e.PID] = p
		}
		if _, locked := want[p]; !locked {
			continue
		}
		o.alive[p] = now
		// Only established connections count: a TIME_WAIT left from before
		// the lock must not be reported as a bypass.
		if e.RemoteIP == nil || e.RemoteIP.IsUnspecified() || e.State != "ESTABLISHED" {
			continue
		}
		remote := net.JoinHostPort(e.RemoteIP.String(), strconv.Itoa(e.RemotePort))
		if e.RemoteIP.IsLoopback() && remote != want[p] {
			// Loopback to something other than its CLUCKIFY port: find the
			// peer. A program talking to itself (both ends one process) is
			// not a way out; anything else is reported as loopback.
			local := net.JoinHostPort(e.LocalIP.String(), strconv.Itoa(e.LocalPort))
			peer, found := owner[remote+"|"+local]
			if found && peer == e.PID {
				continue
			}
			name := "unknown program"
			if found {
				if n, _ := winapi.ProcessName(peer); n != "" {
					name = n
				}
			}
			remote += " → " + name
		}
		id := p + "|" + strconv.Itoa(e.PID) + "|" + strconv.Itoa(e.LocalPort) + "|" + remote
		if o.conns[p] == nil {
			o.conns[p] = map[string]time.Time{}
		}
		o.conns[p][id] = now
		o.seen[id] = now
	}
	// Forget what is older than the window.
	for p, m := range o.conns {
		for id, t := range m {
			if now.Sub(t) > lockObsWindow {
				delete(m, id)
				delete(o.seen, id)
			}
		}
		if len(m) == 0 {
			delete(o.conns, p)
		}
	}
}

// result summarises the window for the wanted programs.
func (o *lockObs) result(want map[string]string) map[string]audit.Observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.ok {
		return nil
	}
	out := map[string]audit.Observation{}
	now := time.Now()
	for p, ep := range want {
		var ob audit.Observation
		if t, ok := o.alive[p]; ok && now.Sub(t) <= lockObsWindow {
			ob.Running = true
		}
		others := map[string]bool{}
		for id := range o.conns[p] {
			remote := id[strings.LastIndex(id, "|")+1:]
			switch {
			case remote == ep:
				ob.ToEndpoint++
			case others[remote]:
			case strings.Contains(remote, " → "):
				others[remote] = true
				ob.Loopback = append(ob.Loopback, remote)
			default:
				others[remote] = true
				ob.Other = append(ob.Other, remote)
			}
		}
		if ob.Running || ob.ToEndpoint > 0 || len(ob.Other) > 0 {
			out[p] = ob
		}
	}
	return out
}
