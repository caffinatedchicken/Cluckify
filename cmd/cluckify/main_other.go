//go:build !windows

// On non-Windows systems CLUCKIFY runs headless (all enabled endpoints, no
// UI). This is used for development and automated testing; the desktop UI is
// Windows-only.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/config"
	"github.com/caffinatedchicken/Cluckify/internal/filter"
	"github.com/caffinatedchicken/Cluckify/internal/gateway"
	"github.com/caffinatedchicken/Cluckify/internal/monitor"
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
	mon := monitor.New(2000)
	gw := gateway.New(mon, nil)
	gw.Lists = filter.NewManager(filepath.Join(filepath.Dir(*cfgPath), "lists"), nil)
	gw.Apply(cfg, true)
	fmt.Printf("%s %s (headless)\n", version.Name, version.Version)
	for _, st := range gw.Statuses() {
		state := "running"
		if st.Err != "" {
			state = "ERROR: " + st.Err
		} else if !st.Running {
			state = "disabled"
		}
		fmt.Printf("  %-20s %-22s profile=%-16s %s\n", st.Name, st.Listen, st.Profile, state)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	t := time.NewTicker(time.Second)
	for {
		select {
		case <-sig:
			gw.StopAll()
			return
		case <-t.C:
			for _, e := range mon.DrainEvents() {
				fmt.Printf("%s [%s] %s\n", e.Time.Format("15:04:05"), e.Kind, e.Message)
			}
		}
	}
}
