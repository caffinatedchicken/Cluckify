//go:build windows

// cluckify-recover is CLUCKIFY's standalone emergency tool. It needs neither
// the GUI nor the service. It only ever looks at objects owned by CLUCKIFY's
// own WFP provider; third-party objects (ProtonVPN, Windows Firewall,
// antivirus, …) are listed for information and are never changed.
//
// It works with the service stopped, disabled or uninstalled.
//
//	cluckify-recover                  same as --list
//	cluckify-recover --list           list CLUCKIFY's WFP objects
//	cluckify-recover --all            also summarise every WFP provider on this PC
//	cluckify-recover --remove         show what would be removed, then ask for confirmation
//	cluckify-recover --remove --yes   remove without asking (scripts)
//	cluckify-recover --dry-run        show what --remove would delete, change nothing
//
// Removal deletes only objects owned by the CLUCKIFY provider, in one WFP
// transaction (all or nothing), and records it in the service journal so the
// service does not re-create Strict Lockdown rules at its next start. Every
// use is logged to %ProgramData%\CLUCKIFY\recover.log.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caffinatedchicken/Cluckify/internal/canary"
	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"github.com/caffinatedchicken/Cluckify/internal/wfpwrite"
	"golang.org/x/sys/windows"
)

func main() {
	all, pause, remove := false, false, false
	for _, a := range os.Args[1:] {
		switch strings.ToLower(a) {
		case "--all":
			all = true
		case "--pause":
			pause = true
		case "--remove":
			remove = true
		case "--yes":
			assumeYes = true
		case "--dry-run":
			remove, dryRun = true, true
		case "--list":
		default:
			fmt.Println("unknown option", a)
			os.Exit(1)
		}
	}
	code := run(all, remove)
	if pause {
		fmt.Print("\nPress Enter to close this window.")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

var assumeYes, dryRun bool

func run(all, remove bool) int {
	fmt.Printf("cluckify-recover %s – stage %s\n", version.Version, svcproto.Stage)
	fmt.Printf("CLUCKIFY WFP provider: {%s}\n\n", svcproto.ProviderKey)
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Println("Reading WFP needs administrator rights: right-click → Run as administrator.")
		return 2
	}
	if remove {
		return removeOwned()
	}
	raw, err := wfpread.Read()
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	n := 0
	for _, p := range raw.Providers {
		if wfpread.IsCluckify(p.ID) {
			n++
			fmt.Printf("provider  %s  persistent=%v service=%q disabled=%v\n", p.Name, p.Persistent, p.ServiceName, p.Disabled)
		}
	}
	for _, sl := range raw.Sublayers {
		if wfpread.IsCluckify(sl.Provider) {
			n++
			fmt.Printf("sublayer  %s  weight=%d persistent=%v\n", sl.Name, sl.Weight, sl.Persistent)
		}
	}
	for _, r := range raw.Rules {
		if wfpread.IsCluckify(r.Provider) {
			n++
			fmt.Printf("filter    %s  layer=%v action=%v persistent=%v boottime=%v disabled=%v\n", r.Name, r.Layer, r.Action, r.Persistent, r.BootTime, r.Disabled)
		}
	}
	if n == 0 {
		fmt.Println("No CLUCKIFY WFP objects found. Nothing of CLUCKIFY's can block your network.")
	} else {
		fmt.Printf("%d CLUCKIFY WFP object(s) found.\n", n)
	}
	if all {
		s := raw.Summary()
		fmt.Printf("\nAll WFP providers on this PC (information only – never changed): %d filters, %d sublayers\n", s.TotalFilters, s.TotalSublayers)
		fmt.Printf("%-18s %-55s %7s %6s %6s %5s %5s %5s\n", "kind", "name", "filters", "block", "permit", "hard", "pers", "boot")
		for _, p := range s.Providers {
			name := p.Name
			if len(name) > 55 {
				name = name[:52] + "..."
			}
			fmt.Printf("%-18s %-55s %7d %6d %6d %5d %5d %5d\n", p.Kind, name, p.Filters, p.Block, p.Permit, p.HardPermit, p.PersistentF, p.BootTimeF)
		}
	}
	return 0
}

func removeOwned() int {
	raw, err := wfpread.Read()
	if err != nil {
		fmt.Println("ERROR:", err)
		logf("remove: read failed: %v", err)
		return 1
	}
	plan := wfpwrite.Plan(raw)
	state, _ := svcclient.ServiceState()
	fmt.Printf("Service state: %s\n", map[svcclient.State]string{svcclient.NotInstalled: "not installed",
		svcclient.Stopped: "stopped", svcclient.Running: "running", svcclient.Other: "starting/stopping/other"}[state])
	if len(plan) == 0 {
		fmt.Println("No CLUCKIFY WFP objects found – nothing to remove.")
		markJournal("cluckify-recover found no CLUCKIFY objects")
		logf("remove: nothing to remove")
		return 0
	}
	fmt.Printf("These %d CLUCKIFY-owned object(s) would be removed (nothing else is touched):\n", len(plan))
	for _, o := range plan {
		fmt.Printf("  %-9s {%s}  %s\n", o.Kind, o.Key, o.Name)
	}
	if dryRun {
		fmt.Println("\nDry run: nothing was changed.")
		logf("dry run: %d object(s) listed", len(plan))
		return 0
	}
	if !assumeYes {
		fmt.Print("\nType REMOVE and press Enter to delete them: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "REMOVE" {
			fmt.Println("Not confirmed – nothing was changed.")
			logf("remove: not confirmed")
			return 3
		}
	}
	done, err := wfpwrite.RemoveOwned()
	if err != nil {
		fmt.Println("FAILED (the transaction was aborted, nothing was removed):", err)
		if state == svcclient.Running {
			fmt.Println("Safe Recovery rules belong to the running service's session: stop the service (sc stop " + svcproto.ServiceName + ") and try again.")
		}
		logf("remove FAILED: %v", err)
		return 1
	}
	markJournal(fmt.Sprintf("%d CLUCKIFY object(s) removed by cluckify-recover", len(done)))
	logf("removed %d CLUCKIFY object(s)", len(done))
	// Verify by reading again.
	raw, err = wfpread.Read()
	if err == nil && len(wfpwrite.Plan(raw)) == 0 {
		fmt.Printf("Removed %d object(s). Verified: no CLUCKIFY WFP objects remain.\n", len(done))
		return 0
	}
	fmt.Println("Removal committed, but verification found CLUCKIFY objects again (or could not read):", err)
	return 1
}

// markJournal records the removal so the service does not repair (re-add)
// Strict Lockdown rules at its next start.
func markJournal(event string) {
	dir := dataDir()
	if dir == "" {
		return
	}
	p := filepath.Join(dir, canary.JournalName)
	j, err := canary.LoadJournal(p)
	if err != nil {
		j = &canary.Journal{} // corrupt journal: replace with an empty one
	}
	if j.Mode == canary.ModeNone && j.Lost == "" && err == nil && !strings.Contains(event, "removed") {
		return
	}
	j.Mode, j.AppID, j.AppPath = canary.ModeNone, "", ""
	j.Lost, j.LostAt = "", time.Time{}
	j.LastEvent = event + " at " + time.Now().UTC().Format(time.RFC3339)
	if err := j.Save(p); err != nil {
		fmt.Println("WARNING: could not update the service journal:", err)
		logf("journal update failed: %v", err)
	}
}

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		return ""
	}
	d := filepath.Join(pd, svcproto.InstallDirName)
	if os.MkdirAll(d, 0o755) != nil {
		return ""
	}
	return d
}

func logf(f string, a ...any) {
	d := dataDir()
	if d == "" {
		return
	}
	p := filepath.Join(d, "recover.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
		os.Rename(p, p+".1")
	}
	fh, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer fh.Close()
	fmt.Fprintf(fh, "%s pid %d: %s\n", time.Now().Format(time.RFC3339), os.Getpid(), fmt.Sprintf(f, a...))
}
