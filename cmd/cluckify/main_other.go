//go:build !windows

// On non-Windows systems CLUCKIFY runs headless (proxy + rules only). This is
// used for development and automated testing; the desktop UI is Windows-only.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
	"github.com/caffinatedchicken/Cluckify/internal/proxy"
	"github.com/caffinatedchicken/Cluckify/internal/rules"
	"github.com/caffinatedchicken/Cluckify/internal/version"
)

func main() {
	cfgPath := flag.String("config", filepath.Join(config.Dir(), "config.json"), "config file")
	flag.Parse()
	store, err := config.Open(*cfgPath, nil)
	if store == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
	cfg := store.Get()
	p := cfg.Active()
	mon := monitor.New(2000)
	eng := rules.NewEngine(p.DefaultPolicy, rules.PruneExpired(p.Rules, timeNow()))
	srv := proxy.New(mon, eng)
	srv.SetSettings(proxy.Settings{Upstream: p.Upstream, BindAdapter: p.BindAdapter, KillSwitch: p.KillSwitch})
	if err := srv.Start(cfg.Listen); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s %s (headless) listening on %s\n", version.Name, version.Version, strings.Join(srv.Addrs(), ", "))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	t := time.NewTicker(time.Second)
	for {
		select {
		case <-sig:
			srv.Stop()
			return
		case <-t.C:
			for _, e := range mon.DrainEvents() {
				fmt.Printf("%s [%s] %s\n", e.Time.Format("15:04:05"), e.Kind, e.Message)
			}
		}
	}
}
