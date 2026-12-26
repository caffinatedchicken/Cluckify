# 0.3.1 – work in progress on branch `release-0.3.1`

Not merged into main until 0.3.0 is released (main = the tested rc).

Done on this branch:
- [x] Unchanged list content no longer uses up the rollback versions: an
      update that downloads the same SHA-256 only records `checked` and
      says "already the newest" (test added).

Next (from ROADMAP "Blocklists that look after themselves" and the owner's wishes):
- [ ] "Update all" button.
- [ ] Optional scheduled list updates (off by default, per-list interval, sanity checks: empty / halved / doubled → keep the old one and tell).
- [ ] List age column ("6 days old", yellow after a week).
- [ ] `$all` / `$document` adblock rules read as the whole domain.
- [ ] Port and profile both in the log; warn when a port and a profile share a name.
- [x] "Check for update" – verified by the owner in rc.1: dashboard button + setting "check when CLUCKIFY opens" (off by default); pre-releases offered only when running a pre-release; only release pages under github.com/caffinatedchicken/Cluckify/releases/ are opened; documented in SECURITY.md. Original note: a button (and an optional check at start, off by default) that asks GitHub for the latest release, shows what is new and opens the download page. No automatic install – self-update comes later, only with BAWK Trust Root signature verification.

## From the owner's 0.3.0 upgrade (2026-12-26)
- [ ] Reinstalling the service removes every lock (correct: clean uninstall), and "Reapply ended Safe rules" is then empty. After a reinstall the owner's CluckingFiles lock was silently gone while the program still used the proxy. Remember the chosen programs (path + port + policy, not filters) outside the service journal and offer "You had 2 locks before the reinstall – apply again?". Until then: say it in the release notes and in the uninstall confirmation.
- [ ] Service page header still says "WFP 0.3, trin D: bloker programmer" while the service runs stage E.
- [ ] Service page description text overlaps on the right ("…portable proxy virker uden tjenesten").
- [ ] CLUCKAUDIT "WFP proxy enforcement" false FAIL (owner, 2026-12-26): right after locking Firefox to 127.0.0.1:3687 it reported 127.0.0.1:9706 and 127.0.0.1:9707 – adjacent loopback ports, most likely Firefox's own internal socket pair, open from before the lock. After restarting Firefox the same check was VERIFIED (158 connections, all to 3687). Fix: remember when each lock was applied and report connections first seen before that as "opened before the lock" (Info, not Failed); skip pairs where both ends are owned by the same process. Still open question to test: can a locked program open a *new* loopback connection to another local port (Windows Firewall loopback permit vs. our soft block)? If yes, a second local proxy would be a way around the lock – measure before claiming either way.
- [ ] HTTP check "unstable" (attempt 2–3 of 3) on both ports again while Firefox was busy (2026-12-26), as on 2026-12-23. Suspects: ESET/AdGuard inspecting loopback. Measure with ESET's protocol filtering for loopback off, once.
- [x] **Loopback (measured)** – owner chose (b); verified in rc.1 (127.0.0.1:8000 → pwsh.exe shown as NOT PROTECTED): CLUCKAUDIT shows a new row "WFP proxy loopback" – NOT PROTECTED with "127.0.0.1:8000 → powershell.exe" when a locked program reached another local program, otherwise Info "loopback is not covered" (never a pass). Pairs where both ends are one process are skipped (fixes the 9706/9707 false FAIL); a fresh lock with a bypass adds a restart hint. Test: lock Firefox, PowerShell listener on 8000, open http://127.0.0.1:8000, run the self-test. Original note: a locked Firefox reached 127.0.0.1:8000. Find the cause with the service's WFP view: which filter permits it (Windows Firewall loopback permit? hard permit?). Options to put to the owner – never decided silently: (a) document only (done in 0.3.0 docs), (b) detect: the lock observer reports loopback connections from a locked program to *another* process's port as "reached another local program" (warning, not a pass), (c) a block for loopback except the endpoint – only if it can be done without overriding other software. Update CLUCKAUDIT's "WFP proxy enforcement" wording: "internet" is verified, loopback is not covered.
- [~] **Morning paper page (owner idea, 2026-12-26)** – The Morning Cluck inside CLUCKIFY: start a read-only watch (15 min / 1 h / 3 h / until stopped), stop it, read the paper on the page (monospace), open the folder. Same engine and data folder as cluck.exe (vendored third_party/morningcluck, alpha.4). A running watch ends cleanly when CLUCKIFY closes. Sidebar buttons shrink in low windows so 15 pages fit. Not yet verified on Windows.
