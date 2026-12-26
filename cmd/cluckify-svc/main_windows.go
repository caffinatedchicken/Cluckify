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
		fmt.Printf("cluckify-svc %s – stage %s (canary test rules and chosen programs only)\n", version.Version, svcproto.Stage)
		return 0
	case "canary":
		sub := ""
		if len(args) > 1 {
			sub = strings.ToLower(args[1])
		}
		return canaryCmd(sub)
	case "app":
		return appCmd(args[1:])
	case "ack":
		return canaryCmd("ack")
	}
	fmt.Printf(`cluckify-svc %s – stage %s (canary test rules and chosen programs only)
Stage E: the canary test rules (a non-existent executable), and blocking of
programs you choose or locking them to one CLUCKIFY port (up to 4 in all),
under ONE of two policies:
  Safe Recovery   – the blocks end when the service stops or crashes, and
                    CLUCKIFY then warns that the programs were unblocked.
  Strict Lockdown – persistent + boot-time filters: the blocks stay through
                    service crashes, stops and reboots until you unblock them
                    (or use the emergency tool cluckify-recover --remove).
The two policies never mix. Nothing system-wide is filtered.

  cluckify-svc install          install to %%ProgramFiles%%\CLUCKIFY and start (admin)
  cluckify-svc uninstall        stop and remove the service and its files (admin)
  cluckify-svc status           print the read-only WFP status (admin)
  cluckify-svc canary safe      apply the canary under Safe Recovery (admin)
  cluckify-svc canary strict    apply the canary under Strict Lockdown (admin)
  cluckify-svc canary remove    remove all CLUCKIFY WFP objects (admin)
  cluckify-svc canary status    show the canary state
  cluckify-svc app block "C:\path\program.exe"            block one program (Safe Recovery, admin)
  cluckify-svc app block --strict "C:\path\program.exe"   block one program (Strict Lockdown, admin)
  cluckify-svc app unblock "C:\path\program.exe"          lift the block or binding (admin)
  cluckify-svc app bind 127.0.0.1:3686 "C:\path\program.exe"
                                 bind a program to a CLUCKIFY endpoint (Safe Recovery, admin):
                                 it may then ONLY reach that endpoint – no direct internet,
                                 LAN, DNS, UDP/QUIC or other endpoints. The program must be set
                                 to use that proxy itself; otherwise it has no network access.
  cluckify-svc app bind --strict 127.0.0.1:3686 "C:\path\program.exe"   same, Strict Lockdown
  cluckify-svc app unbind "C:\path\program.exe"           remove the binding (admin)
  cluckify-svc app reapply      re-apply Safe Recovery rules that ended with the service (admin)
  cluckify-svc app list                                    show blocked programs
  cluckify-svc ack              acknowledge loss / integrity warnings (admin)
  cluckify-svc version
`, version.Version, svcproto.Stage)
	return 1
}

func canaryCmd(sub string) int {
	op := map[string]string{"safe": svcproto.OpCanarySafe, "strict": svcproto.OpCanaryStrict,
		"remove": svcproto.OpCanaryRemove, "status": svcproto.OpStatus, "ack": svcproto.OpAck}[sub]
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
	policy := "Safe Recovery"
	if c.AppMode == "strict" {
		policy = "Strict Lockdown – persistent + boot-time"
	}
	for _, a := range c.Apps {
		state := fmt.Sprintf("%d of %d filters", a.Present, a.Expected)
		if a.Disabled > 0 {
			state += fmt.Sprintf(" (%d DISABLED)", a.Disabled)
		}
		label := "Blocked program: "
		if a.Kind == "proxy" {
			label = "Bound program:   "
			state = "only " + a.Endpoint + " – " + state
			if a.IdentityChanged {
				state += " – PROGRAM FILE CHANGED since it was bound"
			}
		}
		fmt.Printf("%s %s – %s (%s, since %s)\n", label, a.Path, state, policy, a.Applied.Local().Format("2006-01-02 15:04:05"))
	}
	for _, r := range c.Reapply {
		what := "block"
		if r.Kind == "proxy" {
			what = "binding to " + r.Endpoint
		}
		fmt.Printf("Ended (Safe):     %s – %s; re-apply with: cluckify-svc app reapply\n", r.Path, what)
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
		fmt.Printf("WARNING:          %s (at %s) – acknowledge with: cluckify-svc ack\n", c.Lost, c.LostAt.Local().Format("2006-01-02 15:04:05"))
	}
	if c.Tamper != "" {
		fmt.Printf("INTEGRITY:        %s (at %s) – acknowledge with: cluckify-svc ack\n", c.Tamper, c.TamperAt.Local().Format("2006-01-02 15:04:05"))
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
	case "reapply":
		if !elevated() {
			fmt.Println("This needs administrator rights: run it from an elevated prompt.")
			return 2
		}
		return showResult(svcclient.QueryPath(svcproto.OpAppReapply, ""))
	case "unbind":
		sub = "unblock"
	case "bind":
		return bindCmd(args[1:])
	case "restore":
		return restoreCmd(args[1:])
	case "block", "unblock":
	default:
		fmt.Println(`usage: cluckify-svc app block|unblock|unbind "C:\path\program.exe"  |  app bind [--strict] 127.0.0.1:PORT "C:\path\program.exe"  |  app reapply  |  app list`)
		return 1
	}
	strict := false
	rest := args[1:]
	if len(rest) > 0 && strings.EqualFold(rest[0], "--strict") {
		if sub != "block" {
			fmt.Println("--strict is only for app block (unblock works for both policies)")
			return 1
		}
		strict, rest = true, rest[1:]
	}
	if len(rest) < 1 {
		fmt.Println("give the full path of the program's .exe file")
		return 1
	}
	path := strings.Join(rest, " ") // tolerate an unquoted path with spaces
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if !elevated() {
		fmt.Println("This needs administrator rights: run it from an elevated prompt.")
		return 2
	}
	op := svcproto.OpAppBlock
	switch {
	case sub == "unblock":
		op = svcproto.OpAppUnblock
	case strict:
		op = svcproto.OpAppBlockStrict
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
		how := ""
		if strict {
			how = " under Strict Lockdown – the block stays through crashes, service stops and reboots until you unblock it"
		}
		fmt.Printf("OK: %sed %s%s\n", sub, path, how)
	}
	if resp.Status != nil {
		printCanary(resp.Status.Canary)
	}
	return code
}

// restoreCmd: app restore [--strict] "KIND|ENDPOINT|PATH" … – puts back the
// blocks and locks CLUCKIFY remembered (e.g. after a service reinstall).
// KIND is "block" or "proxy"; ENDPOINT is empty for a block.
func restoreCmd(args []string) int {
	strict := false
	if len(args) > 0 && strings.EqualFold(args[0], "--strict") {
		strict, args = true, args[1:]
	}
	if len(args) == 0 {
		fmt.Println(`usage: cluckify-svc app restore [--strict] "proxy|127.0.0.1:PORT|C:\path\program.exe" "block||C:\path\other.exe" …`)
		return 1
	}
	if !elevated() {
		fmt.Println("This needs administrator rights: run it from an elevated prompt.")
		return 2
	}
	failed := 0
	for _, a := range args {
		parts := strings.SplitN(a, "|", 3)
		if len(parts) != 3 || parts[2] == "" {
			fmt.Println("SKIPPED (not KIND|ENDPOINT|PATH):", a)
			failed++
			continue
		}
		kind, ep, path := parts[0], parts[1], parts[2]
		var resp *svcproto.Response
		var err error
		switch kind {
		case "proxy":
			op := svcproto.OpAppBind
			if strict {
				op = svcproto.OpAppBindStrict
			}
			resp, err = svcclient.QueryBind(op, path, ep)
		case "block":
			op := svcproto.OpAppBlock
			if strict {
				op = svcproto.OpAppBlockStrict
			}
			resp, err = svcclient.QueryPath(op, path)
		default:
			fmt.Println("SKIPPED (unknown kind):", a)
			failed++
			continue
		}
		switch {
		case err != nil:
			fmt.Printf("FAILED: %s: %v\n", path, err)
			failed++
		case !resp.OK:
			fmt.Printf("FAILED: %s: %s\n", path, resp.Error)
			failed++
		case kind == "proxy":
			fmt.Printf("OK: %s may again ONLY reach %s\n", path, ep)
		default:
			fmt.Printf("OK: %s is blocked again\n", path)
		}
	}
	if failed > 0 {
		fmt.Printf("%d of %d could not be restored.\n", failed, len(args))
		return 1
	}
	fmt.Println("All restored.")
	return 0
}

// bindCmd: app bind [--strict] ENDPOINT PATH
func bindCmd(args []string) int {
	strict := false
	if len(args) > 0 && strings.EqualFold(args[0], "--strict") {
		strict, args = true, args[1:]
	}
	if len(args) < 2 {
		fmt.Println(`usage: cluckify-svc app bind [--strict] 127.0.0.1:PORT "C:\path\program.exe"`)
		return 1
	}
	ep := args[0]
	path := strings.Join(args[1:], " ")
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if !elevated() {
		fmt.Println("This needs administrator rights: run it from an elevated prompt.")
		return 2
	}
	op := svcproto.OpAppBind
	if strict {
		op = svcproto.OpAppBindStrict
	}
	resp, err := svcclient.QueryBind(op, path, ep)
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	code := 0
	if !resp.OK {
		fmt.Println("FAILED:", resp.Error)
		code = 1
	} else {
		pol := "Safe Recovery – ends if the service stops"
		if strict {
			pol = "Strict Lockdown – stays through crashes, service stops and reboots"
		}
		fmt.Printf("OK: %s may now ONLY reach %s (%s).\n", path, ep, pol)
		fmt.Println("    Set the program to use that proxy (SOCKS5 with remote DNS, or HTTP); otherwise it has no network access.")
	}
	if resp.Status != nil {
		printCanary(resp.Status.Canary)
	}
	return code
}

func showResult(resp *svcproto.Response, err error) int {
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	code := 0
	if !resp.OK {
		fmt.Println("FAILED:", resp.Error)
		code = 1
	} else {
		fmt.Println("OK")
	}
	if resp.Status != nil {
		printCanary(resp.Status.Canary)
	}
	return code
}
