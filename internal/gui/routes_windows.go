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
		var locked []string
		for _, ap := range a.svw.locked {
			if ap.Kind == "proxy" && strings.EqualFold(ap.Endpoint, e.Listen) {
				locked = append(locked, filepath.Base(ap.Path))
			}
		}
		lk := T("route.nolock")
		if len(locked) > 0 {
			lk = fmt.Sprintf(T("route.locked"), strings.Join(locked, ", "))
		}
		lines = append(lines, fmt.Sprintf("▸ %s (%s) → %s · %s · DNS: %s · %s", e.Listen, e.Name, out, ks, dns, lk))
	}
	if len(lines) == 0 {
		return T("route.none")
	}
	return strings.Join(lines, "\n")
}
