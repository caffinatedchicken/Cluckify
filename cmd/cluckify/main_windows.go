//go:build windows

// Command cluckify is the CLUCKIFY desktop application for Windows.
package main

import (
	"path/filepath"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/gui"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

func main() {
	dir := config.Dir()
	store, loadErr := config.Open(filepath.Join(dir, "config.json"), winapi.DPAPI{})
	if store == nil {
		panic(loadErr)
	}
	cfg := store.Get()
	p := cfg.Active()

	mon := monitor.New(2000)
	logDir := filepath.Join(dir, "logs")
	mon.SetLogging(monitor.LogOptions{Enabled: cfg.Logging.Enabled, Dir: logDir, RetentionDays: cfg.Logging.RetentionDays, OmitHosts: cfg.Logging.OmitHosts})
	eng := rules.NewEngine(p.DefaultPolicy, rules.PruneExpired(p.Rules, timeNow()))
	srv := proxy.New(mon, eng)
	srv.Lookup = winapi.LookupClient
	srv.SetSettings(proxy.Settings{Upstream: p.Upstream, BindAdapter: p.BindAdapter, KillSwitch: p.KillSwitch})

	if err := gui.Run(gui.Deps{Store: store, Proxy: srv, Mon: mon, Engine: eng, LogDir: logDir, LoadErr: loadErr}); err != nil {
		panic(err)
	}
	srv.Stop()
}
