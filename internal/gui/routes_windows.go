package gui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/i18n"
)

func (a *App) runningPorts() int {
	n := 0
	for _, e := range a.statuses {
		if e.Running {
			n++
		}
	}
	return n
}

// routesText is "where does the traffic go?": one line per running port –
// the way out, kill switch, DNS and the programs locked to it.
func (a *App) routesText() string {
	T := i18n.T
	var lines []string
	for _, e := range a.statuses {
		if !e.Running {
			continue
		}
		out := e.Route
		switch {
		case strings.HasPrefix(out, "blocked"):
			out = T("route.blocked")
		case strings.Contains(out, "["):
			ad := out[strings.Index(out, "[")+1 : strings.LastIndex(out, "]")]
			if strings.HasPrefix(out, "direct") {
				out = fmt.Sprintf(T("route.via"), ad)
			} else {
				out = strings.TrimSpace(out[:strings.Index(out, "[")]) + " · " + fmt.Sprintf(T("route.via"), ad)
			}
		case out == "direct":
			out = T("route.direct")
		}
		ks := T("route.ks.off")
		if e.KillSwitch {
			ks = T("route.ks.on")
			if e.Tripped {
				ks = T("route.ks.tripped")
			}
		}
		dns := e.DNS
		if e.EncryptedDNS {
			dns += " " + T("route.dns.enc")
		} else {
			dns += " " + T("route.dns.plain")
		}
		lk := a.lockStates(e.Listen)
		lines = append(lines, fmt.Sprintf("▸ %s (%s) → %s · %s · DNS: %s · %s", e.Listen, e.Name, out, ks, dns, lk))
	}
	if len(lines) == 0 {
		return T("route.none")
	}
	return strings.Join(lines, "\n")
}

// lockStates says, for one port, what each lock really is – never more:
// enforced (all filters present), verified (the observer saw its traffic
// go only here), waiting for a restart (running before the lock came back),
// not enforced, ended (waiting for Reapply) or only remembered.
func (a *App) lockStates(listen string) string {
	T := i18n.T
	w := &a.svw
	var parts []string
	pre := map[string]bool{}
	for _, d := range a.preLockAlive() {
		pre[strings.ToLower(strings.TrimSpace(strings.SplitN(d, " (PID", 2)[0]))] = true
	}
	for _, ap := range w.locked {
		if ap.Kind != "proxy" || !strings.EqualFold(ap.Endpoint, listen) {
			continue
		}
		name := filepath.Base(ap.Path)
		switch {
		case ap.IdentityChanged:
			parts = append(parts, fmt.Sprintf(T("lock.changed"), name))
		case ap.Expected == 0 || ap.Present < ap.Expected || ap.Disabled > 0:
			parts = append(parts, fmt.Sprintf(T("lock.notenforced"), name, ap.Present-ap.Disabled, ap.Expected))
		case pre[strings.ToLower(name)]:
			parts = append(parts, fmt.Sprintf(T("lock.restart"), name))
		default:
			st := fmt.Sprintf(T("lock.enforced"), name, ap.Present, ap.Expected)
			obs := lockObserver.result(map[string]string{strings.ToLower(ap.Path): ap.Endpoint})
			if o, ok := obs[strings.ToLower(ap.Path)]; ok && o.ToEndpoint > 0 && len(o.Other) == 0 {
				st += " · " + T("lock.verified")
			}
			parts = append(parts, st)
		}
	}
	for _, ap := range w.reapply {
		if ap.Kind == "proxy" && strings.EqualFold(ap.Endpoint, listen) {
			parts = append(parts, fmt.Sprintf(T("lock.ended"), filepath.Base(ap.Path)))
		}
	}
	for _, m := range w.restore {
		if m.Kind == "proxy" && strings.EqualFold(m.Endpoint, listen) {
			parts = append(parts, fmt.Sprintf(T("lock.remembered"), filepath.Base(m.Path)))
		}
	}
	if len(parts) == 0 {
		return T("route.nolock")
	}
	return strings.Join(parts, "; ")
}
