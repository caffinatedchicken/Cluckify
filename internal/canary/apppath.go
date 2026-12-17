package canary

import (
	"fmt"
	"strings"
)

// criticalWindows are system programs that are never blocked when they live
// under the Windows directory: blocking them can break logon, networking or
// the whole session. (A copy elsewhere – e.g. malware named svchost.exe – may
// be blocked.)
var criticalWindows = map[string]bool{
	"svchost.exe": true, "lsass.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "smss.exe": true, "lsaiso.exe": true,
	"dwm.exe": true, "fontdrvhost.exe": true, "system": true, "registry": true,
	"explorer.exe": true, "conhost.exe": true, "sihost.exe": true, "ctfmon.exe": true,
	"taskhostw.exe": true, "runtimebroker.exe": true, "searchhost.exe": true,
}

// ownPrograms are never blocked anywhere: blocking the proxy would cut every
// proxied program, and the service and recovery tool must keep working.
var ownPrograms = map[string]bool{
	"cluckify.exe": true, "cluckify-svc.exe": true, "cluckify-recover.exe": true,
}

// winClean normalises a Windows path textually (works on any OS for tests):
// backslashes, no "." or ".." segments, no trailing separator.
func winClean(p string) (string, error) {
	p = strings.ReplaceAll(p, "/", `\`)
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' || !((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
		return "", fmt.Errorf("%q is not an absolute drive path (like C:\\Folder\\program.exe)", p)
	}
	var out []string
	for _, seg := range strings.Split(p[3:], `\`) {
		switch seg {
		case "", ".":
		case "..":
			return "", fmt.Errorf("%q contains \"..\"", p)
		default:
			out = append(out, seg)
		}
	}
	return strings.ToUpper(p[:1]) + `:\` + strings.Join(out, `\`), nil
}

// ValidateAppPath checks a program path chosen by the user before any rule is
// made for it. Existence and file type are checked by the Windows side.
func ValidateAppPath(path, installDir, windowsDir string) (string, error) {
	if strings.ContainsAny(path, "\x00\"*?<>|") {
		return "", fmt.Errorf("invalid characters in path")
	}
	if len(path) > 1024 {
		return "", fmt.Errorf("path too long")
	}
	p, err := winClean(path)
	if err != nil {
		return "", err
	}
	lower := strings.ToLower(p)
	base := lower[strings.LastIndex(lower, `\`)+1:]
	if !strings.HasSuffix(base, ".exe") {
		return "", fmt.Errorf("only .exe programs can be blocked")
	}
	if ownPrograms[base] {
		return "", fmt.Errorf("%s is part of CLUCKIFY and is never blocked", base)
	}
	under := func(dir string) bool {
		d, err := winClean(dir)
		if err != nil {
			return false
		}
		d = strings.ToLower(d) + `\`
		return strings.HasPrefix(lower, d)
	}
	if installDir != "" && under(installDir) {
		return "", fmt.Errorf("programs in the CLUCKIFY folder are never blocked")
	}
	if windowsDir != "" && under(windowsDir) && criticalWindows[base] {
		return "", fmt.Errorf("%s is a critical Windows program and is never blocked", base)
	}
	return p, nil
}
