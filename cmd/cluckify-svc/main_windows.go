//go:build windows

// cluckify-svc is CLUCKIFY's privileged Windows service.
//
// Stage A of WFP 0.3: STRICTLY READ-ONLY. It reports the Windows Filtering
// Platform state and the Windows Firewall profiles over a local, ACL-protected
// named pipe. It never adds, changes or removes WFP objects, firewall rules or
// any other system setting (apart from installing/uninstalling itself).
//
// Usage (from an elevated prompt):
//
//	cluckify-svc install     copy to %ProgramFiles%\CLUCKIFY, register and start the service
//	cluckify-svc uninstall   stop and remove the service and its files
//	cluckify-svc status      print the read-only WFP status (no service needed)
//	cluckify-svc version
//
// Add --pause to keep the console window open (used when started from the GUI).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
	"github.com/caffinatedchicken/Cluckify/internal/version"
	"github.com/caffinatedchicken/Cluckify/internal/wfpread"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func main() {
	if is, err := svc.IsWindowsService(); err == nil && is {
		runService()
		return
	}
	args, pause := []string{}, false
	for _, a := range os.Args[1:] {
		if a == "--pause" {
			pause = true
			continue
		}
		args = append(args, a)
	}
	code := run(args)
	if pause {
		fmt.Print("\nPress Enter to close this window.")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func run(args []string) int {
	cmd := ""
	if len(args) > 0 {
		cmd = strings.ToLower(args[0])
	}
	switch cmd {
	case "install":
		return report(install())
	case "uninstall":
		return report(uninstall())
	case "status":
		if !elevated() {
			fmt.Println("Reading WFP needs administrator rights: run this from an elevated prompt.")
			return 2
		}
		b, _ := json.MarshalIndent(wfpread.Status(version.Version), "", "  ")
		fmt.Println(string(b))
		return 0
	case "version":
		fmt.Printf("cluckify-svc %s – stage %s (read-only)\n", version.Version, svcproto.Stage)
		return 0
	}
	fmt.Printf(`cluckify-svc %s – stage %s (read-only)
This service only READS the Windows Filtering Platform state. It changes no
network settings.

  cluckify-svc install     install to %%ProgramFiles%%\CLUCKIFY and start (admin)
  cluckify-svc uninstall   stop and remove the service and its files (admin)
  cluckify-svc status      print the read-only WFP status (admin)
  cluckify-svc version
`, version.Version, svcproto.Stage)
	return 1
}

func report(err error) int {
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	return 0
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
