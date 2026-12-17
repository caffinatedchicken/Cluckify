//go:build windows

package gui

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/netinfo"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

// ------------------------------------------------------------ connections

func (a *App) refreshConns() {
	q := strings.ToLower(strings.TrimSpace(getText(a.connSearch)))
	f := comboSel(a.connFilter)
	a.update(a.connList, func() int {
		all := a.d.Mon.List()
		out := all[:0]
		for _, c := range all {
			switch f {
			case 1:
				if c.Status != monitor.StatusActive {
					continue
				}
			case 2:
				if c.Status != monitor.StatusBlocked {
					continue
				}
			case 3:
				if c.Status != monitor.StatusFailed {
					continue
				}
			}
			if q != "" && !strings.Contains(strings.ToLower(c.App+" "+c.Host+" "+c.Route+" "+c.Reason+" "+strconv.Itoa(c.Port)+" "+c.Protocol+" "+c.Endpoint+" "+c.Profile), q) {
				continue
			}
			out = append(out, c)
		}
		a.conns = out
		return len(out)
	})
}

func statusText(s monitor.Status) string { return i18n.T("st." + string(s)) }

func (a *App) connCell(r, c int) string {
	if r >= len(a.conns) {
		return ""
	}
	x := a.conns[r]
	switch c {
	case 0:
		return x.Start.Format("15:04:05")
	case 1:
		if x.App == "" {
			return i18n.T("unknown")
		}
		return x.App
	case 2:
		return x.Endpoint
	case 3:
		if x.PID == 0 {
			return ""
		}
		return strconv.Itoa(x.PID)
	case 4:
		return x.Protocol
	case 5:
		return x.Host
	case 6:
		return strconv.Itoa(x.Port)
	case 7:
		return x.Route
	case 8:
		return statusText(x.Status)
	case 9:
		return humanBytes(x.Up)
	case 10:
		return humanBytes(x.Down)
	case 11:
		return fmtDur(x.Duration())
	case 12:
		return x.Reason
	}
	return ""
}

func (a *App) connColor(r int) (COLORREF, bool) {
	if r >= len(a.conns) {
		return 0, false
	}
	switch a.conns[r].Status {
	case monitor.StatusBlocked:
		return a.pal.bad, true
	case monitor.StatusFailed:
		return a.pal.accent, true
	case monitor.StatusClosed:
		return a.pal.muted, true
	}
	return 0, false
}

// ------------------------------------------------------------ system monitor

type sysRow struct {
	proc, pid, proto, local, remote, state, prot string
	level                                        int // 0 neutral, 1 good, 2 bad
	sortKey                                      string
}

func hostPort(ip net.IP, port int) string {
	if ip == nil {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

func (a *App) refreshSys(reload bool) {
	T := i18n.T
	q := strings.ToLower(strings.TrimSpace(getText(a.sysSearch)))
	eps, err := winapi.Connections(checked(a.sysUDP))
	if err != nil {
		return
	}
	proxyPorts := map[int]bool{}
	for _, ad := range a.d.Gateway.Addrs() {
		if _, p, err := net.SplitHostPort(ad); err == nil {
			n, _ := strconv.Atoi(p)
			proxyPorts[n] = true
		}
	}
	me := os.Getpid()
	bypass := 0
	var rows []sysRow
	for _, e := range eps {
		name, _ := winapi.ProcessName(e.PID)
		r := sysRow{proc: name, pid: strconv.Itoa(e.PID), proto: e.Proto, local: hostPort(e.LocalIP, e.LocalPort), state: e.State}
		if !e.RemoteIP.IsUnspecified() && e.RemoteIP != nil && e.RemotePort != 0 {
			r.remote = hostPort(e.RemoteIP, e.RemotePort)
		}
		isUDP := strings.HasPrefix(e.Proto, "UDP")
		switch {
		case isUDP:
			if e.LocalIP.IsLoopback() {
				r.prot = T("prot.local")
			} else {
				r.prot, r.level = T("prot.udp"), 2
			}
		case e.State == "LISTEN":
			r.prot = T("prot.listen")
			if e.PID == me && proxyPorts[e.LocalPort] {
				r.prot, r.level = "CLUCKPROXY", 1
			}
		case e.RemoteIP.IsLoopback() && proxyPorts[e.RemotePort] && e.PID != me:
			r.prot, r.level = T("prot.viaproxy"), 1
		case e.PID == me:
			if proxyPorts[e.LocalPort] {
				r.prot = T("prot.local")
			} else {
				r.prot, r.level = T("prot.proxyself"), 1
			}
		case e.RemoteIP.IsLoopback() || e.RemoteIP.IsUnspecified():
			r.prot = T("prot.local")
		case e.State == "TIME_WAIT" || e.State == "CLOSED":
			r.prot = T("prot.bypass")
		default:
			r.prot, r.level = T("prot.bypass"), 2
			if e.State == "ESTABLISHED" {
				bypass++
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(strings.Join([]string{r.proc, r.pid, r.proto, r.local, r.remote, r.state, r.prot}, " ")), q) {
			continue
		}
		r.sortKey = fmt.Sprintf("%d|%s|%s", 2-r.level, strings.ToLower(r.proc), r.remote)
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].sortKey < rows[j].sortKey })
	a.bypassCount = bypass
	if a.page == pgSys || reload {
		a.update(a.sysList, func() int { a.sys = rows; return len(rows) })
	}
}

func (a *App) sysCell(r, c int) string {
	if r >= len(a.sys) {
		return ""
	}
	x := a.sys[r]
	return [...]string{x.proc, x.pid, x.proto, x.local, x.remote, x.state, x.prot}[c]
}

func (a *App) sysColor(r int) (COLORREF, bool) {
	if r >= len(a.sys) {
		return 0, false
	}
	switch a.sys[r].level {
	case 1:
		return a.pal.good, true
	case 2:
		return a.pal.bad, true
	}
	return 0, false
}

// ------------------------------------------------------------ rules

func (a *App) ruleCell(r, c int) string {
	rs := a.cfg.Active().Rules
	if r >= len(rs) {
		return ""
	}
	x := rs[r]
	switch c {
	case 0:
		if x.Enabled {
			return "✓"
		}
		return "—"
	case 1:
		if x.Action == rules.Block {
			return i18n.T("act.block")
		}
		return i18n.T("act.allow")
	case 2:
		if x.Host == "" {
			return "*"
		}
		return x.Host
	case 3:
		if x.Ports == "" {
			return "*"
		}
		return x.Ports
	case 4:
		if x.App == "" {
			return "*"
		}
		return x.App
	case 5:
		if x.Expires == nil {
			return i18n.T("never")
		}
		if time.Now().After(*x.Expires) {
			return "expired"
		}
		return x.Expires.Format("2006-01-02 15:04")
	case 6:
		if e := a.d.Gateway.Engine(a.cfg.ActiveProfile); e != nil {
			return strconv.FormatUint(e.Hits(x.ID), 10)
		}
		return "0"
	case 7:
		return x.Note
	}
	return ""
}

func (a *App) ruleColor(r int) (COLORREF, bool) {
	rs := a.cfg.Active().Rules
	if r >= len(rs) {
		return 0, false
	}
	switch {
	case !rs[r].Enabled:
		return a.pal.muted, true
	case rs[r].Action == rules.Block:
		return a.pal.bad, true
	}
	return a.pal.good, true
}

// ------------------------------------------------------------ network

func (a *App) refreshNet() {
	ads, _ := netinfo.List()
	a.update(a.netList, func() int { a.adapters = ads; return len(ads) })
}

func (a *App) netCell(r, c int) string {
	if r >= len(a.adapters) {
		return ""
	}
	x := a.adapters[r]
	switch c {
	case 0:
		return x.Name
	case 1:
		if x.Up {
			return i18n.T("up")
		}
		return i18n.T("down")
	case 2:
		if x.LikelyVPN {
			return i18n.T("yes")
		}
		return ""
	case 3:
		return strings.Join(x.Addrs, ", ")
	case 4:
		return strconv.Itoa(x.MTU)
	}
	return ""
}

func (a *App) netColor(r int) (COLORREF, bool) {
	if r >= len(a.adapters) {
		return 0, false
	}
	x := a.adapters[r]
	switch {
	case !x.Up:
		return a.pal.muted, true
	case x.LikelyVPN:
		return a.pal.good, true
	}
	return 0, false
}
