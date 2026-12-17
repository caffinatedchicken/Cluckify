//go:build windows

// cluckify-recover is CLUCKIFY's standalone emergency tool. It needs neither
// the GUI nor the service. It only ever looks at objects owned by CLUCKIFY's
// own WFP provider; third-party objects (ProtonVPN, Windows Firewall,
// antivirus, …) are listed for information and are never changed.
//
// Stage A: listing only. Removal arrives with stage B, when CLUCKIFY can
// create WFP objects at all.
//
//	cluckify-recover            same as --list
//	cluckify-recover --list     list CLUCKIFY's WFP objects (should be none in stage A)
//	cluckify-recover --all      also summarise every WFP provider on this PC
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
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

func run(all, remove bool) int {
	fmt.Printf("cluckify-recover %s – stage %s (read-only)\n", version.Version, svcproto.Stage)
	fmt.Printf("CLUCKIFY WFP provider: {%s}\n\n", svcproto.ProviderKey)
	if remove {
		fmt.Println("--remove is not available in stage A: CLUCKIFY cannot create WFP objects yet, so there is nothing to remove.")
		return 2
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Println("Reading WFP needs administrator rights: right-click → Run as administrator.")
		return 2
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
			fmt.Printf("provider  %s  persistent=%v service=%q\n", p.Name, p.Persistent, p.ServiceName)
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
			fmt.Printf("filter    %s  layer=%v action=%v persistent=%v boottime=%v\n", r.Name, r.Layer, r.Action, r.Persistent, r.BootTime)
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
