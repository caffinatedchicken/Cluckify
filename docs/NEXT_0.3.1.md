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
- [ ] "Check for update": a button (and an optional check at start, off by default) that asks GitHub for the latest release, shows what is new and opens the download page. No automatic install – self-update comes later, only with BAWK Trust Root signature verification.

## From the owner's 0.3.0 upgrade (2026-12-26)
- [ ] Reinstalling the service removes every lock (correct: clean uninstall), and "Reapply ended Safe rules" is then empty. After a reinstall the owner's CluckingFiles lock was silently gone while the program still used the proxy. Remember the chosen programs (path + port + policy, not filters) outside the service journal and offer "You had 2 locks before the reinstall – apply again?". Until then: say it in the release notes and in the uninstall confirmation.
- [ ] Service page header still says "WFP 0.3, trin D: bloker programmer" while the service runs stage E.
- [ ] Service page description text overlaps on the right ("…portable proxy virker uden tjenesten").
