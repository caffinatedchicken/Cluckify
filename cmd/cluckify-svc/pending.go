package main

import "strings"

// dropPendingDeletes removes, from Windows' PendingFileRenameOperations
// (pairs of source, destination; an empty destination means "delete at
// next boot"), the delete operations whose source is one of ours. Rename
// operations and every other program's entries are kept unchanged.
//
// Why: an uninstall run from the install folder cannot delete the running
// cluckify-svc.exe and used to schedule its deletion at the next boot. A
// later install to the same path did not cancel that, so the next restart
// deleted the NEW service binary (seen on Windows 2026-12-18): the service
// could not start ("file not found") – Strict Lockdown filters still held,
// but nothing checked them.
func dropPendingDeletes(ops []string, ours []string) (kept []string, dropped []string) {
	norm := func(p string) string {
		p = strings.TrimPrefix(p, `\??\`)
		return strings.ToLower(strings.TrimRight(p, `\`))
	}
	mine := map[string]bool{}
	for _, p := range ours {
		mine[norm(p)] = true
	}
	for i := 0; i+1 < len(ops); i += 2 {
		src, dst := ops[i], ops[i+1]
		if dst == "" && mine[norm(src)] {
			dropped = append(dropped, src)
			continue
		}
		kept = append(kept, src, dst)
	}
	if len(ops)%2 == 1 { // malformed tail: keep it as it was
		kept = append(kept, ops[len(ops)-1])
	}
	return kept, dropped
}
