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
//	cluckify-recover --tamper-test    TEST ONLY: delete one CLUCKIFY Strict Lockdown
//	                                  program-block filter WITHOUT updating the journal,
//	                                  as unauthorized software would; the service must
//	                                  detect and repair it (stage D integrity check)
//
// Removal (canary.Recover): the unlock is recorded in the service journal
// FIRST (or the journal is moved aside if it cannot be written; if neither
// works nothing is removed), then only objects owned by the CLUCKIFY provider
// are deleted in one WFP transaction, then the result is verified. A dry run
// changes nothing, not even the journal. Exit codes: 0 done and verified,
// 1 failed (nothing removed), 3 not confirmed, 4 removed but not fully
// verified. Every use is logged to %ProgramData%\CLUCKIFY\recover.log.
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
		case "--tamper-test":
			tamper = true
		default:
			fmt.Println("unknown option", a)
			os.Exit(1)
		}
	}
	code := 0
	if tamper {
		code = tamperTest()
	} else {
		code = run(all, remove)
	}
	if pause {
		fmt.Print("\nPress Enter to close this window.")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

var assumeYes, dryRun, tamper bool

// tamperTest simulates unauthorized software deleting one Strict Lockdown
// filter. It touches only a CLUCKIFY-owned persistent program-block filter
// and never the journal, so the service's integrity check must find the gap,
// repair it and raise a critical warning. Test use only; asks first.
func tamperTest() int {
	fmt.Printf("cluckify-recover %s – TAMPER TEST (stage D integrity check)\n\n", version.Version)
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Println("This needs administrator rights.")
		return 2
	}
	fmt.Println("This deletes ONE CLUCKIFY Strict Lockdown program-block filter without telling the service,")
	fmt.Println("as unauthorized software would. The blocked program may get network access in one direction")
	fmt.Println("until the service repairs the filter (within about 30 seconds, or at its next start).")
	fmt.Println("Only CLUCKIFY's own objects are touched.")
	fmt.Print("\nType TAMPER (capital letters) and press Enter to continue: ")
	if line, _ := bufio.NewReader(os.Stdin).ReadString('\n'); strings.TrimSpace(line) != "TAMPER" {
		fmt.Println("Not confirmed – nothing was changed.")
		return 3
	}
	key, err := wfpwrite.DeleteOneStrictAppFilter()
	logf("tamper test: deleted %s (err %v)", key, err)
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	fmt.Printf("Deleted filter {%s}. The journal was NOT changed.\n", key)
	fmt.Println("Expected: within ~30 s the service repairs it, the dashboard shows a critical integrity warning,")
	fmt.Println("and `cluckify-svc app list` shows all filters again plus an INTEGRITY line.")
	return 0
}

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
		fmt.Println("No CLUCKIFY WFP objects found.")
	} else {
		fmt.Printf("These %d CLUCKIFY-owned object(s) would be removed (nothing else is touched):\n", len(plan))
		for _, o := range plan {
			fmt.Printf("  %-9s {%s}  %s\n", o.Kind, o.Key, o.Name)
		}
	}
	if dryRun {
		// A dry run changes nothing at all – not WFP and not the journal.
		fmt.Println("\nDry run: nothing was changed (WFP and the service journal are untouched).")
		logf("dry run: %d object(s) listed", len(plan))
		return 0
	}
	if len(plan) > 0 && !assumeYes {
		fmt.Print("\nType REMOVE (capital letters) and press Enter to delete them: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "REMOVE" {
			fmt.Println("Not confirmed – nothing was changed.")
			logf("remove: not confirmed")
			return 3
		}
	}
	dir := dataDir()
	if dir == "" {
		fmt.Println("FAILED: %ProgramData% is not available, so the unlock cannot be recorded – nothing was removed.")
		logf("remove FAILED: no data dir")
		return 1
	}
	unlock, err := canary.LockJournal(dir, 15*time.Second)
	if err != nil {
		fmt.Println("FAILED – nothing was changed:", err)
		fmt.Println("Stop the service (sc stop " + svcproto.ServiceName + ") and try again.")
		logf("remove FAILED: %v", err)
		return 1
	}
	defer unlock()
	r := canary.Recover(canary.FileStore{Path: filepath.Join(dir, canary.JournalName)}, wfpwrite.Live{}, false, time.Now(), "cluckify-recover")
	fmt.Println()
	for _, l := range r.Lines {
		fmt.Println(l)
	}
	if r.Code == canary.RecoverFailed && state == svcclient.Running && len(plan) > 0 {
		fmt.Println("Safe Recovery rules belong to the running service's session: stop the service (sc stop " + svcproto.ServiceName + ") and try again.")
	}
	logf("remove: code %d, removed %d of %d: %s", r.Code, r.Removed, r.Owned, strings.Join(r.Lines, " | "))
	return r.Code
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
