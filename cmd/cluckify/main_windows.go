//go:build windows

// Command cluckify is the CLUCKIFY desktop application for Windows.
package main

import (
	"path/filepath"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/gui"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/winapi"
)

func main() {
	dir := config.Dir()
	store, loadErr := config.Open(filepath.Join(dir, "config.json"), winapi.DPAPI{})
	if store == nil {
		panic(loadErr)
	}
	cfg := store.Get()

	mon := monitor.New(2000)
	logDir := filepath.Join(dir, "logs")
	mon.SetLogging(monitor.LogOptions{Enabled: cfg.Logging.Enabled, Dir: logDir, RetentionDays: cfg.Logging.RetentionDays, OmitHosts: cfg.Logging.OmitHosts})

	lists := filter.NewManager(filepath.Join(dir, "lists"), nil)
	gw := gateway.New(mon, winapi.LookupClient)
	gw.Lists = lists
	// The UI loads the blocklists in the background and only then applies
	// the configuration (and starts the endpoints if "start on launch" is
	// set), so the window appears at once and no endpoint ever runs without
	// its lists.

	if err := gui.Run(gui.Deps{Store: store, Gateway: gw, Lists: lists, Mon: mon, LogDir: logDir, LoadErr: loadErr}); err != nil {
		panic(err)
	}
	gw.StopAll()
}
