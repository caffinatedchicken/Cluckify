//go:build windows

// cluckify-svc is CLUCKIFY's privileged Windows service.
//
// Stage B of WFP 0.3: it reports the Windows Filtering Platform state and the
// Windows Firewall profiles over a local, ACL-protected named pipe, and can
// add/remove ONE test rule set (the "canary") that only matches a
// non-existent executable, to test Safe Recovery, Strict Lockdown and
// emergency recovery. It never filters a real application.
//
// Usage (from an elevated prompt):
//
//	cluckify-svc install     copy to %ProgramFiles%\CLUCKIFY, register and start the service
//	cluckify-svc uninstall   stop and remove the service and its files
//	cluckify-svc status      print the read-only WFP status (no service needed)
//	cluckify-svc canary safe|strict|remove|status   (service must be running)
//	cluckify-svc version
//
// Add --pause to keep the console window open (used when started from the GUI).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/caffinatedchicken/Cluckify/internal/svcclient"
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
		fmt.Printf("cluckify-svc %s – stage %s (canary test rules only)\n", version.Version, svcproto.Stage)
		return 0
	case "canary":
		sub := ""
		if len(args) > 1 {
			sub = strings.ToLower(args[1])
		}
		return canaryCmd(sub)
	case "app":
		return appCmd(args[1:])
	}
	fmt.Printf(`cluckify-svc %s – stage %s (canary test rules only)
Stage C: the canary test rules (a non-existent executable) and blocking of up
to 4 programs you choose, under Safe Recovery only: the blocks end when the
service stops, and CLUCKIFY then warns that the programs were unblocked.
Nothing system-wide is filtered.

  cluckify-svc install          install to %%ProgramFiles%%\CLUCKIFY and start (admin)
  cluckify-svc uninstall        stop and remove the service and its files (admin)
  cluckify-svc status           print the read-only WFP status (admin)
  cluckify-svc canary safe      apply the canary under Safe Recovery (admin)
  cluckify-svc canary strict    apply the canary under Strict Lockdown (admin)
  cluckify-svc canary remove    remove all CLUCKIFY WFP objects (admin)
  cluckify-svc canary status    show the canary state
  cluckify-svc app block "C:\path\program.exe"     block one program (Safe Recovery, admin)
  cluckify-svc app unblock "C:\path\program.exe"   lift the block (admin)
  cluckify-svc app list                             show blocked programs
  cluckify-svc version
`, version.Version, svcproto.Stage)
	return 1
}

func canaryCmd(sub string) int {
	op := map[string]string{"safe": svcproto.OpCanarySafe, "strict": svcproto.OpCanaryStrict,
		"remove": svcproto.OpCanaryRemove, "status": svcproto.OpStatus}[sub]
	if op == "" {
		fmt.Println("usage: cluckify-svc canary safe|strict|remove|status")
		return 1
	}
	if svcproto.IsWriteOp(op) && !elevated() {
		fmt.Println("This needs administrator rights: run it from an elevated prompt.")
		return 2
	}
	resp, err := svcclient.Query(op)
	if err != nil {
		fmt.Println("ERROR:", err)
		if op == svcproto.OpCanaryRemove {
			fmt.Println("With the service stopped, use: cluckify-recover --remove")
		}
		return 1
	}
	code := 0
	if !resp.OK {
		fmt.Println("FAILED:", resp.Error)
		code = 1
	} else if op != svcproto.OpStatus {
		fmt.Println("OK:", sub)
	}
	if resp.Status != nil {
		printCanary(resp.Status.Canary)
	}
	return code
}

func printCanary(c *svcproto.CanaryStatus) {
	if c == nil {
		fmt.Println("No canary information (service older than stage B?).")
		return
	}
	mode := c.Mode
	if mode == "" {
		mode = "none"
	}
	fmt.Printf("\nCanary mode:      %s\n", mode)
	fmt.Printf("Canary path:      %s (exists: %v – must be false)\n", c.Path, c.PathExists)
	if c.AppID != "" {
		fmt.Printf("App ID:           %s\n", c.AppID)
	}
	fmt.Printf("Filters present:  %d of %d expected", c.Present, c.Expected)
	if c.Disabled > 0 {
		fmt.Printf(" (%d DISABLED by BFE)", c.Disabled)
	}
	fmt.Println()
	for _, m := range c.Missing {
		fmt.Println("  missing:", m)
	}
	for _, m := range c.Extra {
		fmt.Println("  unexpected CLUCKIFY filter:", m)
	}
	if len(c.Apps) == 0 {
		fmt.Println("Blocked programs: none")
	}
	for _, a := range c.Apps {
		state := fmt.Sprintf("%d of %d filters", a.Present, a.Expected)
		if a.Disabled > 0 {
			state += fmt.Sprintf(" (%d DISABLED)", a.Disabled)
		}
		fmt.Printf("Blocked program:  %s – %s (Safe Recovery, since %s)\n", a.Path, state, a.Applied.Local().Format("15:04:05"))
	}
	switch {
	case !c.ScopeChecked:
		fmt.Println("Scope check:      not run")
	case len(c.Scope) == 0:
		fmt.Println("Scope check:      OK – every CLUCKIFY filter targets only the canary or a program you chose")
	default:
		fmt.Println("Scope check:      FAILED")
		for _, p := range c.Scope {
			fmt.Println("  ", p)
		}
	}
	if c.Lost != "" {
		fmt.Printf("WARNING:          %s (at %s) – acknowledge with: cluckify-svc canary remove\n", c.Lost, c.LostAt.Local().Format("2006-01-02 15:04:05"))
	}
	if c.LastEvent != "" {
		fmt.Println("Last event:      ", c.LastEvent)
	}
	if c.Error != "" {
		fmt.Println("ERROR:           ", c.Error)
	}
}

func report(err error) int {
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	return 0
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func appCmd(args []string) int {
	sub := ""
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "list":
		return canaryCmd("status")
	case "block", "unblock":
	default:
		fmt.Println(`usage: cluckify-svc app block|unblock "C:\path\program.exe"  |  cluckify-svc app list`)
		return 1
	}
	if len(args) < 2 {
		fmt.Println("give the full path of the program's .exe file")
		return 1
	}
	path := strings.Join(args[1:], " ") // tolerate an unquoted path with spaces
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if !elevated() {
		fmt.Println("This needs administrator rights: run it from an elevated prompt.")
		return 2
	}
	op := svcproto.OpAppBlock
	if sub == "unblock" {
		op = svcproto.OpAppUnblock
	}
	resp, err := svcclient.QueryPath(op, path)
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	code := 0
	if !resp.OK {
		fmt.Println("FAILED:", resp.Error)
		code = 1
	} else {
		fmt.Printf("OK: %sed %s\n", sub, path)
	}
	if resp.Status != nil {
		printCanary(resp.Status.Canary)
	}
	return code
}
