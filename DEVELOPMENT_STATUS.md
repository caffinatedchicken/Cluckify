# Development status

_Last updated: 2026-12-27 · version 0.3.1_

## 0.3.2-rc.2 – CLUCKMIRROR (2027-01-02)
- `internal/mirror`: look-alike check against the user's own list – confusable characters (a reviewed subset of Unicode TR39 for Cyrillic, Greek, digits; rn/vv/cl sequences), punycode decoded (RFC 3492, own decoder, vectors from Python's codec), the protected name used elsewhere, one letter off a long name (≥ 6 letters); own sister domains and approved names never reported. Default list: mitid.dk, borger.dk, skat.dk, sundhed.dk, e-boks.dk, proton, github, filen.io, bitwarden.
- Proxy: checked right after HARD DENY (HARD DENY still wins – tested). Confusables refused; others reported and allowed unless *block all*. One notice per host per 10 minutes, as a security notification.
- GUI: new page **CLUCKMIRROR** – on/off, block all, the two lists, *Try a name*.
- Tests: checker cases incl. real punycode, the reason names the trick, proxy block/warn/repeat/block-all/off/order. **Not verified on Windows yet.**
- Not yet: a CLUCKAUDIT check; the reason text in notices is English.

## 0.3.2-rc.1 (2027-01-02)
- **Owner (17:08):** 0.3.2-rc.1 installed, Firefox restarted (asked for by the lock as designed), running fine.
- **Owner report 2027-01-02:** the About page said "CLUCKIFY 0.3.0-rc.2" while the service was 0.3.1. Not a version bug – the window was an old 0.3.0-rc.2 `Cluckify.exe` still running (no *Morning paper* page, no *Export/Import* buttons), the second "ghost window" in a week. Now the Service page and the About page say so plainly when the window is older than the service ("close it, also in the tray, and start Cluckify.exe from the new folder").
- The About text still said CLUCKIFY "cannot block applications that ignore the proxy" – out of date since the service (0.3.0). Rewritten: the optional service locks up to 4 chosen programs with WFP; no system-wide kill switch yet; never changes Windows Firewall or other security software.

## 0.3.1 – stable (2026-12-27)
- Same code as 0.3.1-rc.9; version number only. rc.9 ran all day on the owner's PC (on since the morning,
  including a Windows restart) without problems; owner gave the go on 2026-12-27 20:38.
- The one surprise of the day was not a bug: the "Update all" button seemed missing because an older
  `Cluckify.exe` was still running in the tray while the file on disk was already rc.9 (hash checked:
  identical to the release). After a restart of the program the button was there. Idea for 0.3.2: tell the
  user when the file on disk is newer than the running program.
- **Owner test (20:5x):** *Check for update* in rc.9 found 0.3.1 (test version → stable) – verified. After the
  upgrade and service reinstall the Firefox lock came back by itself; CLUCKIFY asked for Firefox to be restarted
  (it was running before the lock returned – as designed); after that everything fell into place.

## 0.3.1-rc.9 (2026-12-27)
- Startup-window note grouped by program, service restart vs Windows start, routes two lines per port.
- **Owner test:** files replaced; Firefox had not fully exited yet (its processes linger a few seconds), so the service reported it as running before the lock came back; after Firefox was closed completely (checked in Task Manager) and started again, the warning disappeared by itself and Firefox was locked as before – verified. **Windows restart (11:4x):** after a normal restart the service reported *"Safe Recovery rule(s) re-applied automatically after a clean stop, 7 s after Windows started: firefox.exe"*, no program running before the lock, Firefox locked 5 of 5 filters, no red line – **verified. Measured startup window on the owner's PC: 7 s.**
- **Trusted update – owner test with PuTTY (11:30):** putty.exe 0.84 locked to 127.0.0.1:3688 (Safe), then overwritten with 0.85. The service reported: *"putty.exe was updated – signed by Simon Tatham, the same as when it was locked – lock kept, identity updated (SHA-256 7056ca2f6a9f → d01fdb5aae8f)"*, no integrity warning, lock 5 of 5 filters. **Offline Authenticode check and trusted update: verified (positive case).** Negative case (11:35): putty.exe overwritten with an unsigned file → *"⚠ Integritetsadvarsel … Proxylås putty.exe → 127.0.0.1:3688: programfilen er ændret, siden den blev låst (SHA-256 d01fdb5aae8f → d9779b0bd2b2) – the new file has no valid signature …"*, lock kept – **verified (negative case)**. Trusted updates: both directions verified.

## 0.3.1-rc.8 (2026-12-27)
- **Owner test (service update while Firefox ran):** the clean stop of the old service and start of the rc.8 service re-applied the Firefox lock automatically; routes view showed "firefox.exe låst (håndhævet, 5 af 5 filtre) · verificeret"; the service reported Firefox as already running before the lock came back – correct, the note was too long (every PID) and said "after Windows started" for a service restart – fixed in rc.9. Automatic re-apply after a clean stop: verified. Windows restart: not yet tested.
- Automatic re-apply of Safe locks after a clean stop (owner's choice A), startup window measured (uptime, already-running programs), per-lock states in the routes view, trusted updates (offline Authenticode: same subject and issuer). Owner's requirements of 10:11 addressed; test plan docs/TEST_SAFE_STARTUP.md.

## 0.3.1-rc.7 (2026-12-26)
- DNS sinkhole named; remembered locks kept during an uninstall started from the GUI.
- **Owner test on Windows (2026-12-27 morning):** after the PC was shut down overnight, the Safe Recovery lock of Firefox had ended with the service (by design). At start the dashboard showed *"Du havde 1 lås/blokering(er) … firefox.exe → 127.0.0.1:3687 – de er IKKE aktive nu"* with **Put locks back** / **Forget them**; pressing Put locks back (one UAC prompt) brought the lock back – Firefox connections all via 127.0.0.1:3687 again. **Remembered locks: verified.** "Where does the traffic go?" showed both ports out via ProtonVPN (bound), kill switch on, DoH d.adguard-dns.com (encrypted) – verified.
- Finding: with Safe Recovery a lock ends at every shutdown, so Firefox is unlocked each morning until put back.

## 0.3.1-rc.6 (2026-12-26) – implemented, not yet verified on Windows
- Dashboard routes view, CLUCKAUDIT hard-loopback cause (service reports HardLoopback), export/import settings.

## 0.3.1-rc.5 (2026-12-26) – implemented, not yet verified on Windows
- Missing translations added (svc.lost.again, lists.updateall, ago.*, cluck.folder) + test that every GUI key exists in en and da.

## 0.3.1-rc.4 (2026-12-26)
- Ended-lock note calm (Info) when the program is locked again.
- **Owner test:** CLUCKAUDIT showed the ended-lock event as Info ("… og er aktiv igen") – verified. The dashboard showed the raw key `svc.lost.again%!(EXTRA …)` – translation missing, fixed in rc.5. Firefox unblocked and locked again by hand (5 of 5 filters).

## 0.3.1-rc.3 (2026-12-26)
- Remembered locks + `cluckify-svc app restore`, lists "Update all" + age, service page title, full repaint after layout, Morning paper folder label/footer.
- **Owner test on Windows (21:2x):** service reinstalled at rc.3 ("kører – version 0.3.1-rc.3, trin E"); Firefox lock active again (5 of 5 filters, proxy enforcement VERIFIED, 26 connections all to 3687); "Update all" works; new service page title shown; the description no longer shows ghost text. Finding: the old "ended because the service was stopped" event stayed NOT PROTECTED after the lock was back – softened on the branch. The lock was put back by hand ("Lock program to a proxy port"), after CLUCKIFY warned that Firefox was no longer locked – so the warning is verified, but **"Put locks back" (remembered locks) is not yet verified**: test at the next service reinstall.

## 0.3.1-rc.2 (2026-12-26)
- Morning paper page (The Morning Cluck vendored from TheMorningCluck 53cae9d / alpha.4).
- **Owner test on Windows:** a 15-minute watch from the page printed a full paper (Firefox locked: 21 loopback, 0 internet – agrees with CLUCKAUDIT; PING.EXE 87x traced by the owner to Filen's rclone monitor script) – verified.

## 0.3.1-rc.1 (2026-12-26)
- Update check (button + optional start check, off by default), CLUCKAUDIT loopback row, same-process pairs skipped, restart hint, unchanged block-list downloads. Checklist: docs/NEXT_0.3.1.md.
- **Owner test on Windows (2026-12-26):** update check answered "Du har den nyeste version (0.3.1-rc.1)" – verified. Loopback row: with Firefox locked to 127.0.0.1:3687 and a PowerShell listener holding a connection from Firefox open on 127.0.0.1:8000, CLUCKAUDIT showed *WFP proxy loopback – NOT PROTECTED: firefox.exe reached … 127.0.0.1:8000 → pwsh.exe* while *WFP proxy enforcement* stayed VERIFIED (31 connections, all to 3687, none directly off the PC) – verified. HTTP check "unstable" (attempt 2 of 3) on both ports again.

## Loopback finding (owner, 0.3.0, 2026-12-26)
- **Cause measured (22:55):** with WFP connection auditing (event 5156) the permitted loopback connection firefox.exe → 127.0.0.1:8000 (ALE auth connect, layer 48) was allowed by filter run-time ID 218401 = **"ProtonVPN permit IPv4 loopback"** (provider {94ac8f7b-9db3-4769-bf22-d59ea5f9c9ec}, sublayer {479c0bdd-c6f1-451e-9f58-c6282deea347}, FWP_ACTION_PERMIT, flag **FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT** = a hard permit). A hard permit in another sublayer wins over CLUCKIFY's soft blocks, and CLUCKIFY never overrides third-party rules. So the loopback gap comes from ProtonVPN's kill-switch design (it keeps local apps working), not from Windows. Open question: is loopback blocked by the lock when ProtonVPN is disconnected?
- Firefox locked to 127.0.0.1:3687 (Safe), restarted after the lock: CLUCKAUDIT "WFP proxy enforcement" VERIFIED (158 connections, all to 3687).
- But a PowerShell listener on 127.0.0.1:8000 received a connection from firefox.exe (PID shown by Get-NetTCPConnection) when http://127.0.0.1:8000 was opened (Firefox does not proxy localhost by default). **Loopback is not covered by a lock.** Documented in GUIDE/GUIDE_DA/README as a measured limit. Cause not yet proven (suspect: Windows loopback permit vs. CLUCKIFY's soft blocks).
- Earlier the same day the enforcement check reported 127.0.0.1:9706/9707 (Firefox internal pair from before the lock) as a bypass – a wrong label for an old connection, but the loopback reachability itself is real.

## 0.3.0 – stable (2026-12-26)
- Same code as 0.3.0-rc.5; version number only. Owner gave the go for release on 2026-12-26 after the rc week.

## Release check for stable 0.3.0 – passed (owner, Windows Sandbox, 2026-12-25)
- Upgrade alpha.24 → rc.3: service reinstalled, settings kept.
- rc.5 Blocklists page: profile row on its own line at ~1160 px; the note shows all three lines.
- rc.5 endpoint 127.0.0.1:3686 running with DoH Quad9 (encrypted DNS) and three block lists.
- Clean uninstall: "no CLUCKIFY WFP objects exist… Service removed. The log in %ProgramData%\CLUCKIFY was kept"; no CLUCKIFY service left in services.msc. Reinstall afterwards: installed to C:\Program Files\CLUCKIFY (admin-only), recovery tool installed, service running.
- rc week on the owner's own PC: owner reports no service crash – "har kørt upåklageligt".

## 0.3.0-rc.5 – layout only (2026-12-25)
- Owner's rc.4 check: on the Blocklists page at ~1150 px wide, Profile + "Use / stop using" were off-page; the note was cut after two lines. Profile row now wraps to its own line when buttons + row do not fit; note gets three lines.

## 0.3.0-rc.4 – text only (2026-12-25)
- Owner's rc.3 check in Windows Sandbox: **upgrade alpha.24 → rc.3 passed** (service reinstalled, settings kept, service "0.3.0-rc.3, stage E"); the four rc.3 fixes seen on the profile page. Four more right-column labels were cut (LAN access "– frarådes", critical warnings "– anbefales", security events, LEARNING) → shortened in DA/EN.
- Noted for 0.3.1 (cosmetic): a *disabled* checkbox (DNS fallback while Windows DNS is chosen) is drawn with Windows' classic etched text, which looks blurry on the dark theme.

## 0.3.0-rc.3 – layout only (2026-12-25)
- Owner chose an rc.3 for the clipped texts seen on his rc.2 profile page (2026-12-22): DNS note (a warning) given room, direct-connections checkbox wraps (BS_MULTILINE), shorter "bind to adapter" label, CLUCKGUARD note kept inside the page. No logic changed.
- **Before stable 0.3.0:** clean uninstall in Windows Sandbox (the upgrade passed with rc.3).

## rc observation (owner, 2026-12-23)
- CLUCKAUDIT on endpoint 127.0.0.1:3688 (ProtonVPN binding, kill switch, DoH AdGuard DNS, six block lists): one run marked **HTTP "unstable" – worked on attempt 2 of 3, earlier attempts interrupted by something on the PC**; the next three runs were all verified. Reported honestly as designed (retries never hide instability). Suspects if it recurs: AdGuard or ESET inspecting loopback traffic (same family as the CluckNS loopback mystery). Block lists verified with live samples; "programs around the proxy" warning shows 31–36 established connections not using CLUCKIFY (expected for unbound programs).

## 0.3.0-rc.1 – release candidate (2026-12-18)
Decision (user, 2026-12-18): release 0.3 with stages A–E; stage F (CLUCKTREE, system kill switch) in a later release.
- Pre-release fixes: unbind rewrites a pending identity warning ("binding has since been removed"); service integrity/recovery texts translated for the Danish UI (`audit.TranslateEvent`, test); Re-apply greyed out unless Safe rules ended; Strict bind log wording; test script flushes the DNS cache, warns on 127.x answers, reports slow (>1 s) connect refusals as N/A.
- User guide `docs/GUIDE.md` + `docs/GUIDE_DA.md`.
- Found on Windows (rc.1 GUI, 20:44): the dashboard headed every integrity warning "Strict Lockdown filters were missing or disabled" – also a file-identity warning for a Safe binding (MANTRA.exe was briefly missing while the user swapped in a new build; the 30-s check caught that gap correctly). Heading is now the neutral "Integrity warning"; the text after it says what happened. Translation of the event text itself confirmed working on Windows.
- **Before stable 0.3.0:** a few days of everyday use with MANTRA locked (Safe) without a service crash; one upgrade from an alpha and one clean install/uninstall.

## 0.3.0-alpha.24 – crash fix in the WFP library; honest direct tests
**Second script run (alpha.23, 2026-12-18 18:59; Proxifier closed, AdGuard and IDM running):**
- **The service crashed** while locking nslookup (`app bind` → `SafeSession.AddApp` → `wf.Session.AddRule` → `toFilter0`, `runtime.throw` in `bulkBarrierPreWrite`). Cause: tailscale/wf's arena allocator (`malloc.go`) does not align allocations; after an odd-sized string a struct with pointers can land on a misaligned address, and the Go runtime throws when the GC write barrier is active – intermittent. This also explains the unexplained alpha.8 crash during `app block`. **Fix:** 8-byte alignment of every arena allocation (local fix, documented in third_party/README.md and THIRD_PARTY_NOTICES.md).
- **Direct connections did not work at all, even without a lock** (baseline: `exit 7 … after 2050 ms`; a CLUCKIFY block fails in ~10–20 ms, so this was a different failure – the direct path on the PC was not working). Every direct test of that run is therefore inconclusive. **Correction:** the earlier statement "with Proxifier closed the lock held" (18:40, alpha.22/23 notes) is **not proven** – that failure had the same ~2-s signature. What stands: with Proxifier running, a locked curl reached the internet directly (bypass). The redirector warning stays; its basis is that measurement, not a proven "safe when closed".
- Otherwise in that run: allowed path, other port refused, Strict 7/7 incl. service kill, tamper repaired, emergency recovery – PASS; the IDM download pop-ups showed that IDM's network integration takes over downloads of other programs (curl).
**Third script run (alpha.24, 2026-12-18 19:28; Proxifier and IDM closed, DNS cache flushed, AdGuard + ProtonVPN + ESET + Windows Firewall running): PASS 27 · FAIL 0 · N/A 3 · 1 limitation.**
- Baseline direct works; locked: direct refused in 10–20 ms (Safe and Strict, also after a service kill), other CLUCKIFY port refused by the proxy, an established direct download is cut when the lock is applied (curl exit 56), UDP and TCP DNS from nslookup blocked, changed program file detected, Safe lock ends after a crash and is reported, Strict 7/7 survives kill + service restart, a deleted filter is repaired and reported, emergency tool removes everything and nothing comes back in 40 s, third-party filter counts unchanged.
- No service crash this run (incl. the `app bind nslookup` step that crashed before). Stress check afterwards (19:40): **100 × bind + unbind of curl, service still running throughout.** Strong evidence for the alignment fix, not a mathematical proof – the crash depended on GC timing.
- Root cause of the earlier "direct fails even unlocked": **Windows' DNS cache still held Proxifier's fake loopback addresses (example.com → 127.211.0.48) after Proxifier was closed.** `ipconfig /flushdns` fixed it. Proxifier-style DNS faking leaves the resolver poisoned after exit.
- ProtonVPN disconnect + reconnect with a Strict binding (19:43): filters 7/7 unchanged; afterwards direct `000`, via 3686 `200`. PASS.
- **Windows restart with a Strict binding (19:49, `-AfterRestart`): direct refused (49 ms), service started by itself, allowed path 200, 7/7 filters. PASS 4/4**, cleanup removed the binding.
- **MANTRA 0.57 test build ("ChickenShield Gateway", fixed proxy 127.0.0.1:3687, own Proxy Lock on) + CLUCKIFY Safe binding (20:05): audit "WFP proxy enforcement – verified: observed 3 connection(s) during the self-test and the last 30 minutes, all to 127.0.0.1:3687".** First end-to-end result of an app's own lock confirmed by CLUCKIFY's independent observation. Before re-binding, the audit correctly reported that the old binding pointed at a deleted 0.55 exe (no false "protected").
- Open (minor): after `unbind`, an unacknowledged identity warning for the removed binding still says "the binding still applies to this path" – misleading wording; should say the binding was removed.
- **Stage E verified on Windows 2026-12-18 (alpha.24)**, with these documented limits – not claimed as protected: IPv6, LAN and QUIC not measured on this PC (no IPv6, no router, curl without HTTP/3; only UDP blocking in general is measured); `socks5://` lets Windows' DNS client resolve the name (use `socks5h://` or HTTP proxy); software with its own redirect driver (measured: Proxifier while running) can bypass a lock – shown on the dashboard; IDM not tested; WebView2 (shared `msedgewebview2.exe`) is not covered by a per-app lock → CLUCKTREE/stage F; Proxifier-style DNS faking can leave Windows' DNS cache poisoned after it exits.

**Script:** if direct connections do not work without a lock, all direct tests (incl. the established-connection test) are reported N/A with the reason instead of PASS/FAIL.

## 0.3.0-alpha.23 – redirector warning only while the program runs
**Windows (alpha.22, 18:51):** the dashboard warned *Proxifier Provider, Internet Download Manager Provider are running* although Proxifier had been closed: their WFP filters stay registered after the program exits. (The claim that the lock held with Proxifier closed was later found to be unproven – see alpha.24.) **Fix:** a redirecting provider counts as active only while its program runs (Proxifier.exe, IDMan.exe, AdGuard, NetLimiter, GlassWire – Toolhelp process snapshot, standard library); providers without a known program (WinDivert, NetFilter SDK) count while they have filters. Otherwise *info: installed*. Whether IDM bypasses a lock is not measured – if it runs, the warning stays until tested.

## 0.3.0-alpha.22 – stage E script run: Proxifier bypass found
**Windows run of tools/stage-e-test.ps1 (alpha.21, 2026-12-18 18:29, AdGuard paused, ProtonVPN connected, Proxifier running):**
- PASS: allowed path via the bound port (SOCKS5 and HTTP proxy); other CLUCKIFY port refused (WFP or the proxy: *program is bound to another CLUCKIFY endpoint*); UDP DNS and TCP DNS of a locked nslookup blocked; changed program file detected (*PROGRAM FILE CHANGED*, SHA-256 shown); Safe crash: lock ends, the proxy still refuses the other port, *Ended (Safe)* reported at start; Strict: 7/7, allowed path works also with the service killed, intact after service restart; tamper: deleted block repaired and reported within 45 s; emergency recovery (service running): 9 objects removed, not re-created after 40 s, journal empty.
- N/A: IPv6 (no IPv6 on this network), LAN (no router reachable over HTTP), QUIC (Windows' curl has no HTTP/3 – UDP blocking shown with nslookup).
- LIMITATION (documented, expected): `socks5://` (local name resolution) works – names are resolved by the Windows DNS client, not by the program; use `socks5h://`.
- **FAIL: direct connection of the locked curl succeeded (Safe and Strict, also after the service crash), and an established direct download was not reset.** Reproduced by hand; the direct request did not appear in CLUCKIFY's connection list (it did not go through CLUCKIFY). **With Proxifier closed the direct connection was refused.** Cause: Proxifier's own network driver takes the program's connection before CLUCKIFY's soft WFP blocks are consulted, and Proxifier.exe then connects out. (An earlier manual test at 16:36 with Proxifier running did block the direct connection – presumably Proxifier's rules did not handle curl at that time.)
**Response (CLUCKIFY never changes or overrides other software):** the self-test reports *WFP proxy lock and redirecting software: not protected* when programs are locked while Proxifier, AdGuard, WinDivert, IDM, NetLimiter or GlassWire have WFP filters (info when installed but idle); the dashboard shows it as a critical warning; the stage E script warns and asks before running when such software is running. The background observation would also flag such connections (they do not go to the bound port). Script: curl's error text is logged cleanly (no PowerShell NativeCommandError block).
**Stage E is not approved yet:** re-run the script with Proxifier closed (and once with it running but not handling the test programs).

## 0.3.0-alpha.21 – guided stage E validation script
- `tools/stage-e-test.ps1` (also attached to the release): baseline (IPv6/LAN reachability, HTTP/3 support, third-party WFP counts), Safe lock of curl (allowed SOCKS5/HTTP, direct, other port, IPv6, LAN, QUIC or N/A, DNS through Windows' client as a documented limitation, established connection reset), nslookup locked (UDP and TCP DNS), file fingerprint change, Safe crash, Strict lock (allowed/direct/other port, crash, tamper repair, ack), emergency recovery (not re-created after 40 s), Windows restart (`-AfterRestart`), third-party WFP counts compared. Every administrative step needs a typed JA; cleanup always runs (except when stopping on purpose for the restart); MANTRA's lock is kept or re-locked.
- Acknowledging warnings now also clears the list of ended Safe rules, so a later re-apply cannot bring back rules the user has let go (e.g. the test's curl).

## 0.3.0-alpha.20 – observation over time
**Windows result (alpha.20, 2026-12-18 18:10):** MANTRA locked (Safe) to 127.0.0.1:3687, streaming from the seedbox – self-test **0 failed**; *WFP proxy lock: verified* (rules) and **WFP proxy enforcement: verified – observed 2 connection(s), all to 127.0.0.1:3687 and none elsewhere**. Systemmonitor showed the same two connections ("Via CLUCKPROXY"). First real application with enforcement verified by observation. Stage E still needs the curl checklist (bypass attempts, Strict, crash/restart, tamper, identity, recovery) before approval.
**Windows test (alpha.19, 2026-12-18):** self-test 0 failed; MANTRA's lock rules *verified*; but *no connections observed* even while MANTRA streamed – MANTRA fetches a track from the seedbox in seconds and then plays from its cache, so a ~3-s snapshot taken ~10 s into the self-test missed it. AdGuard paused: the earlier *forwarding unstable* on 3686 became *verified* (one run – to be repeated with AdGuard on/off before drawing a conclusion).
**Changes:**
- **Background observer:** while CLUCKIFY runs, locked programs' established TCP connections are sampled every 5 s and kept for 30 minutes; the self-test judges enforcement from that record plus live samples ("observed N connection(s) during the self-test and the last 30 minutes, all to … / that do not go to …").
- Locking a program again removes its entry from the *ended Safe rules* list (it no longer shows "Ended (Safe) … re-apply" next to an active lock).
- The audit's recovery line is built from the structured loss (program names, time, stopped / ended uncleanly) and translated, instead of the service's English text.

## 0.3.0-alpha.19 – first real application locked (MANTRA) + audit fixes
**Windows test (alpha.18, 2026-12-18):**
- curl locked (Safe) to 127.0.0.1:3687: through the port 200 OK, direct refused – the WFP permit works and the blocks hold.
- **MANTRA** (the user's music player, WinHTTP) locked to 3687: first "connection failed". WFP's own block log (event 5157) showed why: with MANTRA's *ChickenShield* adapter binding active, it resolves names itself over TCP 53 to the VPN's DNS (10.2.0.1) on the VPN adapter and never uses a proxy – correctly blocked (direct DNS). With the adapter preference cleared and MANTRA restarted, it uses WinHTTP with Windows' proxy (set to 127.0.0.1:3687) and **plays and caches through CLUCKIFY while locked**.
- Not covered by the lock: MANTRA's Living Lyrics runs in WebView2 (`msedgewebview2.exe`, a shared runtime path) – a child process with its own network access (CLUCKTREE, stage F). MANTRA 0.57 plans a fixed proxy setting (no system proxy, no fallback), native lyrics fetching and a WebView2 request filter.
**Found (audit):** (1) *WFP canary: failed – objects exist but no rule set* although the objects were MANTRA's lock (the stage B check ignored program rules); (2) *not running* for a program that was only idle (playing from cache) – the connection table only shows processes with open connections. **Fix:** program rules count as recorded rules; the wording is "no connections observed (not running, or idle)", and the table is sampled 8× over ~3 s, each connection counted once. Also: clearer message when a program already has a rule.

## 0.3.0-alpha.18 – WFP stage E: application proxy enforcement (awaiting Windows verification)
- **Proxy bindings:** `cluckify-svc app bind [--strict] 127.0.0.1:PORT "program.exe"`, GUI from the file picker or the Systemmonitor (menu of CLUCKIFY ports × Safe/Strict), unbind, re-apply ended Safe rules on request. WFP: blocks for everything + one soft permit (TCP to exactly the port), Strict adds boot-time blocks; scope check accepts only that exact permit (mutation-tested).
- **Proxy-side identity:** every port refuses programs bound to another port (process image path, not the port); covers VPN hard permits on loopback.
- **File identity:** SHA-256 at binding, checked at start and every 30 s; a change is a critical integrity warning.
- **No fallback:** critical warning when a binding's port is not running; kill switch per profile unchanged.
- **Audit:** enforcement verified only by observing the program's established TCP connections; any other destination = failed; UDP/DNS/boot assumed.
- **Tests:** endpoint validation, key shape (Safe 5, Strict 7, v6 layer, endpoint-dependent keys), scope (exact permit only – 10 mutations), permit vs block in CompareSpecs, hash covers kind/endpoint/sha (stage C/D journals unchanged), Safe bindings kept for re-apply, file identity, appblock bindings ≠ blocks, proxy refusal on other ports, audit judgement, protocol.
- **Not yet verified on Windows** – see docs/WFP_STAGE_E_TEST.md. Stage F not started.

## ✅ Stage D complete on Windows – 2026-12-18 (alpha.16) + alpha.17 fix
All items of docs/WFP_STAGE_D_TEST.md passed on real Windows (ProtonVPN, Windows Firewall and ESET present):
- **Persistence:** the Strict Lockdown block of curl.exe held through a service crash, a clean stop, the service set to disabled, and two Windows restarts (once with the service binary missing – Windows alone enforced it); after the alpha.16 install fix the service starts by itself after a restart and reports "intact".
- **Integrity:** `cluckify-recover --tamper-test` deleted one filter; the periodic check found it and repaired it within 30 s ("1 of 6 filters missing … repaired at 15:49:47"), shown as INTEGRITY in the CLI and as a critical warning.
- **Unlock:** GUI and CLI unblock → curl 200 OK at once, no CLUCKIFY objects left.
- **Emergency recovery:** service stopped and running – 8 objects removed, verified; the block was not re-created at service start nor by the integrity check after 40 s.
- **Refusals:** Safe block or Safe canary while Strict is active, svchost.exe, cluckify.exe, uninstall with objects present, non-admin – all refused.
- **Third-party policies:** after the whole stage, ProtonVPN (34), Windows Firewall (150/48/10), ESET (60) and the total (389) were unchanged; ProtonVPN reconnected normally with a Strict block active; dx.bi and other programs unaffected.
- **Notifications:** categories independent (no pop-up from ordinary categories when off, critical still shown), confirmation before turning critical off, grouping seen live ("repeated 3 times"), dashboard section *Uløste kritiske advarsler*.
**Found:** the emergency tool (and `canary remove`) wrote a fresh journal and so dropped an unacknowledged integrity warning. **Fix (alpha.17):** unacknowledged loss and integrity warnings are kept; they are only cleared by an explicit acknowledgement (`cluckify-svc ack` / dashboard button). Regression test added.
Stage E is **not started** – it needs explicit approval.

## 0.3.0-alpha.16 – stage D Windows results so far + install fix
**Windows test (alpha.15, 2026-12-18):**
- Notifications: four categories shown, old "all" migrated to all four; with only *critical* on, a proxy refusal and *Copy* gave no pop-up; turning critical off asks for confirmation. Grouping seen live: first refusal one pop-up, repeats within a minute silent, then one "(repeated 3 times)".
- Strict block of curl.exe: 6 of 6 filters (4 persistent, 2 boot-time), provider/sublayer persistent with no service name; direct curl and curl via the proxy refused (VPN on and off; with the VPN off the loopback connection to the proxy is reset by WFP, with it on the proxy refuses); dx.bi and other programs unaffected.
- `taskkill` of the service → curl still blocked; restart → "intact … ended uncleanly". Clean stop → still blocked. Service set to *disabled* → filters stay enabled, curl blocked; restart → "intact".
- **Windows restart:** curl blocked right after login **while the service was not running at all** – Strict Lockdown is enforced by Windows alone. The dashboard said so correctly ("not running – Windows still enforces … cannot check it").
**Found:** after the restart the service did not start: *file not found*. An uninstall run from the install folder (14:02) had scheduled `cluckify-svc.exe` for deletion at next boot; later installs to the same path did not cancel it, so the restart deleted the new alpha.15 binary (also explains a failed start at 12:53). **Fix:** uninstall renames the running binary aside (`…exe.del-<pid>`) and schedules only that copy; install cancels pending delete-at-boot operations that target CLUCKIFY's own binaries (only those entries; regression test). The service now depends on BFE (starts after the Base Filtering Engine).

## 0.3.0-alpha.15 – WFP stage D: Strict Lockdown for chosen programs + notification policy (awaiting Windows verification)
- **Strict Lockdown program blocks:** six filters per program (persistent connect + accept v4/v6, boot-time connect v4/v6), applied as the complete set in one transaction; block = journal first, unblock = filters first (every interruption ends in "blocked"); start-up and 30-s integrity check with repair and a critical *tamper* warning until acknowledged (`cluckify-svc ack` / dashboard). Safe and Strict never mix; no direct switching.
- **Emergency recovery** unchanged (records the unlock first, clears Strict program blocks so they are not re-created). New test option `cluckify-recover --tamper-test` deletes one Strict filter behind the service's back.
- **GUI:** separate *Block program – Safe Recovery / Strict Lockdown* buttons; watchdog distinguishes a Safe block that ended (lost protection) from a Strict block whose service is not running (still enforced, cannot be checked); integrity events and blocks not fully in place are critical warnings; proxy keeps refusing blocked programs.
- **Notification policy:** categories info / blocked / security / critical with separate check boxes; critical on by default, independent, confirmation to turn off; old levels translated with critical on; grouping (1 min per key, summary "repeated N times"), pacing (≥ 4 s), critical first and never dropped; dashboard section *Uløste kritiske advarsler* + acknowledge button; tray tooltip shows the count.
- **Tests:** canary (Strict keys, hash incl. app mode, class/mixing rules, StrictSet, start-up repair and tamper record, CheckStrict, recovery clears Strict blocks – mutation-checked), notify (grouping, pacing, critical first/never dropped, independent prefs), config migration, appblock Strict, svcproto ops, audit Strict + integrity.
- **Not yet verified on Windows:** everything above – see docs/WFP_STAGE_D_TEST.md. Stage E is not started.

## ✅ Stage C complete on Windows – 2026-12-18 (alpha.14)
Final run with alpha.14 installed from the release folder: emergency tool installed; curl.exe blocked (4/4) → `cluckify-recover --remove` with the service running removed 6 objects, verified 0 remain → **blocking curl again in the same service session worked (4/4)** (fix 2 confirmed) → `canary remove` reported "Safe Recovery session closed: 4 filter(s) removed (block lifted: curl.exe)" → `uninstall` found no CLUCKIFY objects and removed the service. All stage C checklist items (direct/established/UDP/proxy-detour blocking with and without ProtonVPN, crash and stop handling, watchdog warning, refusals, GUI buttons, emergency tool with the service running) passed on real Windows. The one unexplained alpha.8 service crash was not seen again (crash.log in place).
Stage D (Strict Lockdown for a real program) is **not started** – it needs explicit approval.

## 0.3.0-alpha.14 – stage C item 8 + three fixes
**Windows test (2026-12-18):** with the service running and curl.exe blocked, `cluckify-recover --remove` removed the 6 CLUCKIFY objects (4 program-block filters + the session's sublayer and provider), verified 0 remain, the journal reads "none", and curl reaches example.com again. Stage C item 8 passed.
**Found in the same log:**
1. After unblocking the last program the session stayed open, so its provider + sublayer (2 objects) made `uninstall` refuse. **Fix:** the session is closed when nothing is left to enforce.
2. After the emergency tool removed the objects of the still-open session, the service would have tried to add new filters to a sublayer that no longer existed (block would fail). **Fix:** each change checks that the sublayer is still there and re-adds provider + sublayer if not.
3. Installing from the install folder itself tried to copy cluckify-recover.exe onto itself ("Access is denied"). **Fix:** detected and reported; the install banner now shows the version.

## 0.3.0-alpha.13 – stage C checklist results + honest remove report
**Windows test (alpha.12, 2026-12-18):**
- Watchdog: block curl → kill the service at once → dashboard line and pop-up (once "Notifications" was not set to Off – it was, which silently suppressed the warning); after restart the service reports the loss in Danish with the program name and "crashed".
- Refusals: cluckify.exe (own program), svchost.exe (critical Windows program), a non-existent file, Strict canary while a program is blocked, and a block from a non-elevated prompt – all refused.
- GUI buttons: Block/Unblock program open the file dialog, block (4/4 filters, direct curl refused) and unblock (200 OK again).
**Found:** `canary remove` with a blocked program said "0 CLUCKIFY object(s) removed" – the program's 4 dynamic filters vanish when the Safe Recovery session is closed, before the count. **Fix:** the event now says "Safe Recovery session closed: N filter(s) removed (block lifted: …); then …" (only recorded after Recover verified 0 objects remain).
**Open:** stage C item 8 (cluckify-recover --remove with the service running).

## 0.3.0-alpha.12 – file dialog fix
**Found on Windows:** "Block program …" (and profile import/export) opened no file dialog. The filter string contains NUL separators, and `syscall.UTF16FromString` returns nil for any string with a NUL, so the click panicked silently. **Fix:** the filter is encoded with `utf16.Encode` (NULs kept, double-NUL end); regression test `TestFilterUTF16KeepsNULsAndEndsDouble`.

## 0.3.0-alpha.11 – stage C results + watchdog fix
**Windows test (alpha.10, 2026-12-18), ProtonVPN connected unless noted:** blocked curl.exe → direct connection refused; via the proxy refused by the proxy (SOCKS5 reply 2, alpha.9 fix confirmed); an **established** 200 kB/s download was reset the moment the block was applied (`Recv failure: Connection was reset`); **UDP** (nslookup.exe → 9.9.9.9) timed out while blocked and answered after unblocking; 6 block/unblock rounds and the exact earlier crash sequence (stop/start → canary remove → app block) did not reproduce the alpha.8 crash (crash.log stayed empty); `taskkill` of the service → direct connection works again at once while the proxy keeps refusing curl until the service restarts; restart → loss reported (*uncleanly*), dashboard line shown.
**Found:** no pop-up after the kill – the watchdog only knew the blocked programs from its last 15-s status poll, so a service that died within 15 s of a block was never noticed. The dashboard loss text was English in the Danish UI.
**Fix:** the watchdog reads the blocked programs from the service journal (same source as the proxy), so it knows them even if the service never answered; the service reports a loss in structured form (programs + crash/stop) and the GUI shows it in the user's language. Pop-ups also need Windows notifications allowed for CLUCKIFY (Settings → System → Notifications, not in Do not disturb).

## 0.3.0-alpha.10 – service crash diagnostics
- **Found in the stage C test (2026-12-18 09:56):** `app block curl.exe` made the service process exit (1067) right after logging the request; no error was written because a Windows service has no console. The same sequence had worked twice before in the previous service process, so the cause is not deterministic; it is not guessed at.
- **Diagnostics:** Go's crash output (fatal errors such as access violations and unrecovered panics, all goroutine stacks) now goes to `%ProgramData%\CLUCKIFY\crash.log`. A panic while handling one request is recovered, logged with its stack in service.log and answered with an error, instead of taking the service down (WFP transactions and locks are released by their deferred calls).
- Safe Recovery behaved as designed during the crash: the block ended, the next start reported it, nothing was re-applied.

## 0.3.0-alpha.9 – proxy honours program blocks
- **Windows test of alpha.8 (2026-12-18):** a blocked curl.exe could not connect directly (VPN on and off). Via CLUCKIFY's proxy it was refused with the VPN off (WFP blocked the loopback connection in 0 ms) but **got through with ProtonVPN connected** (200 OK) – the loopback connection was allowed and the proxy connected out for it. Control: unblocked → 200 OK.
- **Fix:** the proxy refuses programs listed as blocked in the service journal (read-only for users; re-read on change, at most once per second; a corrupt journal keeps the last list). Reason in Forbindelser: *program blocked by the CLUCKIFY service*. Not a CLUCKBAN violation. Cluckify.exe still links no WFP code.
- Watchdog text: after a service stop the program can connect *directly* again; the proxy still refuses it until the service restarts.

## 0.3.0-alpha.8 – WFP stage C (block one program, Safe Recovery)
- Block up to 4 chosen programs (connect + accept, IPv4 + IPv6) in the service's dynamic session; `cluckify-svc app block|unblock|list`, GUI buttons with a file picker and a confirmation that names the Safe Recovery consequence.
- Path validation, elevated-only, journal with rollback, start-up loss report, mode rules (no Strict canary next to program blocks), scope check extended to chosen programs, GUI watchdog, audit checks (*verified* rules / *assumed* traffic).
- Tests: path validation, deterministic keys, scope with apps, journal hash compatibility and tampering, start-up loss report, transition rules, audit honesty.
- **Not verified on Windows yet.** Checklist: docs/WFP_STAGE_C_TEST.md – key questions: established connections, UDP, loopback/proxy, and ProtonVPN hard permits.

## 0.3.0-alpha.7 – stage B Windows results + service-link fix
**Windows test (user, 2026-12-17, alpha.6):** passed – Safe Recovery (2/2 filters, crash → 0 objects + "ended uncleanly … NOT re-applied", clean stop → "service was stopped"), Strict Lockdown (4/4 incl. 2 boot-time filters, enumerable while BFE runs; crash, clean stop and reboot → intact), no real traffic affected (ProtonVPN, Proxifier/Chrome), no direct Safe↔Strict switching, emergency recovery with the service STOPPED (dry run and refusals leave the journal byte-identical by SHA-256; REMOVE → 6 objects removed, exit 0, 393→389 filters, every other provider unchanged; service start afterwards → no re-creation), non-admin writes refused (pipe and journal ACL), uninstall refused while objects exist. App-ID method matched Windows' own form.
**Finding:** with the provider linked to the service, `sc config … start= disabled` immediately disabled the provider and both persistent filters (boot-time stayed enabled); the flag survived `auto` + reboot; the start check wrongly called it "intact". Replacing the objects (`canary strict`) cleared it.
**Fixes:** provider without service name; start check repairs disabled filters; journal/log name who removed (`cluckify-svc canary remove` vs `cluckify-recover`); REMOVE prompt says capital letters; install verifies copied binaries (size + SHA-256, refuses empty files) and warns loudly when cluckify-recover.exe is missing. **alpha.7 verified on Windows (same evening):** provider `service=""`; `start= disabled` → all filters stay `disabled=false`, also after a reboot with the service disabled; `auto` + start → 4/4 intact. **Item 1 passed too:** a list that cannot be downloaded (`https://example.invalid/…`, enabled, used by the ports' profiles) kept both endpoints closed; disabling/removing it reopened them. A normal catalog list closes the endpoint only for the seconds of its first download. **Stage B complete on real Windows.**
**UI to-dos found in the test:** header says "PROXY STOPPET" when endpoints are *kept closed* by a missing list (should say so); Lists page has two similar buttons (*Slå til/fra* = all profiles, *Brug / stop med at bruge* = one profile) and new lists go to the profile being edited, not the one in the profile box – confusing; recover prompt wording fixed in alpha.7.

## 0.3.0-alpha.6 – stage B review fixes
Independent review of alpha.5 found three issues; all fixed with regression tests (`internal/canary/recover_test.go`; each test was checked to fail when the old bug is put back):
- **Dry run modified the journal** when no WFP objects existed (`markJournal` ran before the dry-run check). The dry run now changes nothing, with or without objects (also checked byte-for-byte on disk).
- **Recovery reported success although the journal update failed**, and deleted before recording the unlock (an interruption could let the service "repair" Strict rules). Now: unlock recorded first (journal moved aside if unwritable, nothing removed if neither works), failed removal restores the previous journal, full success (exit 0) only when the journal reads back "no rules" and no CLUCKIFY objects remain; otherwise exit 4. `cluckify-svc canary remove` uses the same procedure. A shared admin-only lock file prevents the service and the recovery tool from overwriting each other's journal. `canary apply` now reports a journal write failure instead of only logging it.
- **Safe → Strict closed the dynamic session before Strict was applied.** Direct switching (both directions) is now refused; the current policy stays active; remove the canary first.
- Still stage B; nothing of stage C implemented. Not yet verified on Windows.

## 0.3.0-alpha.5 – WFP stage B (canary) + blocklist fail-closed
- **Blocklists:** an endpoint whose profile has a selected list that cannot be loaded (not downloaded, missing, failed integrity check) now **stays closed** with the reason on the dashboard, in the status and in the self-test; one notification per new error. Before, it ran and only counted the list as "missing". A manual Start while lists load at start-up is deferred until loading finished (header: "… (starter bagefter)"), so it cannot bypass initialisation. Tests: gateway, audit, filter (reason for a failed load).
- **Stage B:** canary rules (non-existent executable in the protected install folder) under Safe Recovery (dynamic) and Strict Lockdown (persistent + boot-time); journal with integrity hash; start-up crash/restart/reboot handling (Safe: report, never re-apply; Strict: verify/repair); elevated-only pipe writes; scope self-check; `cluckify-recover --remove/--dry-run` without the service; GUI buttons; audit checks *WFP scope*, *WFP canary*, *WFP recovery*. Details: docs/WFP_PLAN.md §7a.
- **Not verified yet:** everything WFP-related in this release has only been compiled and unit-tested in the sandbox (no Windows). Checklist: docs/WFP_STAGE_B_TEST.md. **Stage C waits until every item has passed on real Windows.**

## 0.3.0-alpha.4 – faster start-up; stage A confirmed

- **Stage A confirmed on Windows (user):** reboot with the service installed – network fine, service running, 0 CLUCKIFY WFP objects; renaming a file in `Program Files\CLUCKIFY` as a normal user fails (only possible after an admin prompt, as intended); kill switch on 3687 re-enabled; recovery listing done.
- **Slow start after reboot (reported):** blocklists were parsed synchronously before the window appeared (≈0.2 s per 300k domains, ≈0.8 s per 1M on a fast CPU; much slower right after boot with a busy disk/antivirus). Now the window and tray icon appear at once, the header shows "LOADING BLOCKLISTS …", lists load in the background, and endpoints start **only after** loading – no endpoint ever runs without its lists. A manual start during loading is respected.
- Self-test duration: the first status query enumerates all WFP filters through the service; the service caches it for 10 s.

## 0.3.0-alpha.3 – start with Windows

- **Windows test (user, 2026-12-17):** reboot with "Start CLUCKIFY with Windows", Proxifier autostart and ProtonVPN auto-connect – works. Confirms the earlier "no internet after reboot" was the start-up order (CLUCKIFY not running while Proxifier and the fail-closed kill switch were), not the stage A service. Remaining stage A item: reboot **with** the service installed.

- New option on the Profiles page: **Start CLUCKIFY with Windows** – per-user `HKCU\…\CurrentVersion\Run` entry (no admin, visible in Task Manager → Startup) that starts Cluckify.exe with `--tray` (hidden in the notification area). Enabling it also enables "Start proxy when CLUCKIFY opens". If the portable exe has moved, the checkbox shows unchecked and Apply re-points the entry to the current copy.
- Correction: alpha.2's advice referred to a "Start with Windows" option that did not exist yet (the existing option only started the proxy when CLUCKIFY was opened manually).

## 0.3.0-alpha.2 – clear kill-switch messages; stage A hardening

- **Windows test of alpha.1:** self-test 22 verified · 10 simulated · 0 unstable · 1 assumed · 4 not protected · 0 failed; *WFP service* and *WFP objects (0 CLUCKIFY objects)* verified; ProtonVPN filters detected and read without error.
- **Reported after a reboot:** no internet until the user intervened. Most likely cause (to be confirmed by a reboot without the service): Proxifier starts with Windows while CLUCKIFY did not, and/or a port's kill switch refused traffic before the VPN was connected – both fail-closed by design, but CLUCKIFY gave no clear explanation. `cluckify-recover` in stage A cannot change anything, so it cannot have been the fix.
- **New:** one localized notification when a port's kill switch starts or stops blocking (also right after start-up), a persistent red line on the dashboard and in the tray tooltip, and no per-connection "blocked" notifications for kill-switch refusals (no notification flood).
- **cluckify-svc hardening:** the pipe server can no longer spin on repeated errors (backoff up to 30 s, at most 5 log lines, 4 MB log cap); stage text "A (read-only)" shown consistently.
- README troubleshooting section for start-up order with Proxifier.

## 0.3.0-alpha.1 – WFP stage A (read-only service)

- **cluckify-svc.exe** (optional Windows service, LocalSystem): installs itself to `%ProgramFiles%\CLUCKIFY` with a protected ACL (administrators write, users read/execute), logs to `%ProgramData%\CLUCKIFY\service.log`. It **only reads** WFP (providers, sublayers, filters via a dynamic session that adds nothing) and the Windows Firewall profile policy. No network settings are changed.
- **Pipe** `\\.\pipe\cluckify-svc`: `PIPE_REJECT_REMOTE_CLIENTS`, network SID denied, SYSTEM/Administrators full, interactive users read/write; first-instance flag against pipe squatting; 5 s deadline; strict JSON protocol – only `ping` and `status`; unknown fields/ops rejected and logged with the client program path.
- **GUI client** (stdlib only, Cluckify.exe has no new dependencies): checks the pipe server's PID against the service's PID from the service manager (imposter protection) and opens the pipe with `SECURITY_IDENTIFICATION`.
- **cluckify-recover.exe**: standalone; lists CLUCKIFY's own WFP objects (and, with `--all`, every provider for information). Removal arrives with stage B.
- **Uninstall** refuses if CLUCKIFY owns any WFP objects (points to the recovery tool) and never touches third-party objects.
- New GUI page *Tjeneste (WFP)*; CLUCKAUDIT checks *WFP service* and *WFP objects*.
- Vendored, pinned: tailscale/wf, golang.org/x/sys (windows), go4.org/netipx – used only by the two new programs (third_party/README.md).
- Not run in the sandbox (no Windows): every Windows-facing part needs the checklist in docs/WFP_STAGE_A_TEST.md.
- Requirements recorded for later stages: verify enforcement with ProtonVPN/Windows Firewall/other security software; test new **and established** TCP/UDP connections on policy change; atomic updates with rollback; uninstall removes only CLUCKIFY objects; never disable or modify third-party policies.

## 0.3 planning – WFP service (docs/WFP_PLAN.md)

- Libraries inspected by cloning: tailscale/wf (BSD-3, selected), wireguard-windows firewall (MIT, reference), ProtonVPN win-app (GPLv3, reference – dynamic + permanent kill-switch sessions), simplewall and Portmaster (GPLv3, reference).
- Offline build check: tailscale/wf at commit 6fbb0a6 + x/sys v0.30.0 + netipx cross-compile for Windows with Go 1.24 (throw-away prototype, not in the repo).
- WFP facts used: block overrides permit across sublayers unless a permit is hard; no parent-process/PID condition at ALE_AUTH_CONNECT → CLUCKTREE is best effort in user mode.
- Architecture decisions AD-15 (tailscale/wf vendored), AD-16 (no hard permits), AD-17 (children inherit restrictions only); threats T36–T39.
- Next: step A (read-only service + recovery `--list`), only after the user approves starting implementation.

## Decisions 2026-12-17 – priorities and obfuscation research

- Priorities set (see ROADMAP): WFP enforcement + anti-bypass → CLUCKROUTE → PQ verification → ODoH / ECH / browser / Maybenot-DAITA integration. Obfuscation research must not delay these.
- Patented DNS obfuscation (US 12,375,501) on hold – no implementation or reproduction until licensing/GPLv3 is clarified.
- Reviewed: NDSS 2026 Adaptive Tamaraw (trace-based, closed world, still >100 % bandwidth/time, cooperating endpoint, code without licence); perlab-uc3m benchmark repo (MIT, Android app – results not included).
- New architecture decision AD-14: experimental obfuscation separated from production features.

## Research added after 0.2.5 – CLUCKOBSCURA and CLUCKQUANTUM

- docs/TRAFFIC_PRIVACY.md: what observers see today, RFC 8467/9230/9849, Maybenot/DAITA, ephemeral defences, WFDefProxy, VPN fingerprinting; client-only vs. cooperating endpoint; verification plan and audit levels (verified / simulated / research-stage / unsupported / unknown effectiveness). PoPETs 2026 and WFDefProxy full texts read (supplied by the user); C&S 2022 DNS defence paper: abstract and introduction read – the only client-only measure found (padding + decoy queries + delays, accuracy >95 % → 7–9 %); overhead figures now from US patent 12,375,501 (totals inconsistent – baseline apparently subtracted twice); patent blocks implementation until licensing is settled; Sensors 2026 energy study added.
- docs/POST_QUANTUM.md: FIPS 203/204/205, RFC 10024; **finding: CLUCKDNS already offers X25519MLKEM768 first** (Go 1.24 default, tested locally), but Go 1.24 cannot report the negotiated group; Require-PQ is feasible by offering only the hybrid group (fail closed). Browser traffic stays outside CLUCKIFY's control.

## 0.2.5 – LEARNING, LOCKDOWN, notification levels

- **LEARNING (per profile):** connections that no rule or blocklist decided (only the default policy) are listed on the new *Learning* page with program, host, port, count and time. Nothing is approved automatically. Decisions: *Allow 5 min* (expiring rule), *Allow this session* (in-memory rule until CLUCKIFY exits), *Allow always* / *Block always* (profile rule), *Ignore*. Behind Proxifier, rules omit the program (it would only say Proxifier.exe). The list is bounded (1000 entries); self-test connections are never recorded.
- **Templates:** NORMAL, STRICT, **LEARNING** (allow + list) and **LOCKDOWN** (deny by default + STRICT limits + list, with a confirmation dialog). Templates only change protection settings, never upstream, DNS, lists or rules.
- **Notifications:** *All*, *Important only* (kill switch, quarantine, errors, blocked connections waiting in LOCKDOWN) or *Off*. Older configs keep their behaviour.
- CLUCKAUDIT: "LEARNING" simulation (an undecided connection is listed and blocked under deny-by-default; a rule-decided one is not).
- Tests: 81 passing, `-race` clean. GUI not run in the sandbox.

## 0.2.4 – stricter simulations (second Windows test)

- Windows test of 0.2.3 confirmed: Proxifier.exe is listed as "Warning only" and traffic keeps flowing.
- The same self-test showed **CLUCKBAN release: failed** with an empty reason. Cause: the simulated connection was *allowed*, but the test answer was lost on the way back (the known Windows loopback resets), and simulations counted "answer missing" as "refused". That could also have let a *refusal* check pass although CLUCKIFY allowed the connection.
- Fix: only CLUCKIFY's own SOCKS answer decides whether a simulated connection was refused; a lost test answer counts as allowed. Regression test added.
- Tests: 75 passing, `-race` clean.

## 0.2.3 – CLUCKBAN fix from the first Windows test

- **Found on Windows (user test, ProtonVPN + Proxifier + STRICT):** five visits to `portquiz.net:8080` quarantined **Proxifier.exe** – CLUCKIFY only sees Proxifier as the client, so *all* traffic routed through Proxifier was cut off for 10 minutes. The same weakness applies to browsers: any web page can make a browser request forbidden ports, so a page could cut off the user's browsing (T32).
- **Fix:** browsers and relays (Proxifier, Chrome, Edge, Firefox, Brave, Opera, Vivaldi, …) are **warn-only** by default: they appear in the list as "Warning only" with a notification, but are never blocked. An explicit opt-in (with a warning dialog) restores blocking for them. Other programs are quarantined as before.
- Quarantine list: new status column, details and notifications in Danish; whitelist label no longer cut off.
- CLUCKAUDIT: new check "CLUCKBAN and browsers" (simulated: Proxifier stays reachable after repeated violations).
- Known limitation: behind Proxifier, per-program rules and quarantine cannot see the real program (Proxifier does not pass it on). Use Proxifier's own per-program rules to send programs to different CLUCKIFY endpoints.
- Tests: 74 passing, `-race` clean.

## 0.2.2 – HARD DENY and CLUCKBAN

- **HARD DENY** (config `hardDeny`, page *Protection*): global rules that only block, evaluated first on every endpoint – before CLUCKBAN, kill switch, CLUCKGUARD, rules and lists. A rule must name a host, port or program (a blanket rule is refused). "Block everywhere" on the Connections page is the emergency block (with confirmation). Hit counters per rule.
- **CLUCKBAN v1** (config `ban`, opt-in): counts only these violations per program – forbidden port (CLUCKGUARD), local network (incl. names resolving to local addresses), invalid proxy requests, optional connection flood (off by default). Default 10 violations in 60 s → 10 min quarantine on all endpoints. Never: blocklist/rule hits, CLUCKIFY itself, unknown programs, Windows system processes, whitelisted programs. Reason, time and count shown; "Release now" and "Release and never quarantine"; tray notification. Quarantines live in memory and end on restart.
- Evaluation order: loop protection → HARD DENY → CLUCKBAN → kill switch → CLUCKGUARD → rules → blocklists → default.
- CLUCKAUDIT: HARD DENY priority (canary rule vs. allow-all rule), CLUCKBAN quarantine / release / "blocklist hits never count" simulations with a canary program; "CLUCKBAN off" is reported as not protected. All new texts in Danish.
- Tests: 73 passing, `-race` clean. GUI page not run in the sandbox – needs a look on Windows.

## 0.2.1 – first application-protection slice

- **CLUCKAUDIT levels:** new **simulated** (proven in an isolated in-memory simulation of the same code) and **unstable** (passed only after retries). Retried successes are no longer shown as verified. Each simulation must be refused *for the reason under test*; a refusal for another reason is reported as inconclusive.
- **Danish self-test texts:** all check names and results follow the UI language; a test fails if any audit string lacks a Danish version or uses different format verbs.
- **CLUCKGUARD (user mode, per profile):** allowed destination ports and "block local network" (private, loopback, link-local, ULA, multicast; local names such as `localhost`, `*.local`, `*.lan`, `*.home.arpa`, single-label names). Checked before rules and blocklists – an allow rule cannot widen it. Names that resolve to local addresses are refused at connect time (DNS rebinding), for both CLUCKDNS and Windows DNS. Templates NORMAL and STRICT (80,443 + no LAN).
- Audit: port allowlist, local network and DNS-rebinding simulations per endpoint; "program protection: not protected" when no guard is set.
- Planning: recovery-policy requirement for 0.3 (Safe Recovery / Strict Lockdown, persistent + boot-time filters, journal, emergency tool, crash/reboot audit) – docs/APP_PROTECTION.md §5a.
- Tests: 63 passing, `-race` clean. GUI not run in the sandbox (Wine unavailable) – the new profile-page controls need a check on Windows.

## Planning added after 0.2.0 – application protection

- Brief "Advanced Application & Network Protection" incorporated: [docs/APP_PROTECTION.md](docs/APP_PROTECTION.md) – CLUCKROUTE, CLUCKGUARD, CLUCKBAN, CLUCKSHIELD and security profiles sorted into user-mode / WFP service / driver / browser / research; ROADMAP (0.2.1–0.4), ARCHITECTURE (privileged service design, AD-10…AD-12) and THREAT_MODEL (T22–T28) updated.
- Research findings: per-app block/permit and inbound/port rules need only WFP filters from a privileged user-mode service; dynamic WFP sessions give automatic rollback; ALE filtering is stateful (replies need no rules); transparent redirection requires a callout driver (or WinDivert).
- Gap found against the brief: 0.2.0 reports retried probes as "verified (passed on attempt N)" – the brief requires an **unstable** level. Scheduled first in 0.2.1.

## 0.2.0 – released

- Final Windows self-test on rc.1, **with and without Proxifier: 22 verified · 1 assumed · 3 not protected (user's own choices) · 0 failed**.
- Known limitation: on this Windows machine the HTTP probe's 400 answer is occasionally reset on the first attempt, **also without Proxifier**; retries pass and are reported. Affects only CLUCKIFY's error/refusal answers (the request is refused either way); cause not yet identified (likely Windows/security-software behaviour on loopback). Tracked for 0.2.x.

## 0.2.0-rc.1 – release candidate

- Fourth Windows self-test (alpha.7): endpoint 3686 fully green (incl. HTTP + relay); the HTTP probe reset now appeared on 3687 instead – it **moves between endpoints from run to run**, so it is a transient Windows reset affecting the probe, not an endpoint or protection problem. All protection checks (interception, simulations, kill switch, DoH via Quad9 live, blocklists) were green on both endpoints.
- Probes now read the full answer and retry up to 3 times; success after a retry is reported transparently ("passed on attempt N of 3"); a persistent failure is still reported.
- Verified on real Windows by the user so far: Proxifier → CLUCKIFY → Chrome, blocklists, ProtonVPN adapter binding, kill switch, DoH (Quad9), two independent endpoints, Endpoints page and Self-test page.
- Tests: 54 passing (stable over 3 `-race` runs).
- ✅ Confirmed all-green (apart from user-chosen ⚠) on Windows; long-running stability to be observed in daily use.

## 0.2.0-alpha.7 – third Windows self-test

- Result with alpha.6: **interception verified on both endpoints**, all simulations verified (kill-switch drop, DNS fail-closed), **live DoH via Quad9 verified**, three blocklists verified. Remaining: HTTP probe reset (`forcibly closed`) on both endpoints; relay on the direct endpoint lost its data.
- Fix: **lingering close** (FIN + short drain) after HTTP error responses and SOCKS refusals – avoids Windows sending RST and the client losing the answer (same technique as Go's net/http `closeWriteAndWait`). This also makes block pages/refusals reach apps reliably on Windows.
- Relay diagnostics: the test server counts accepts, so the audit now tells apart "outbound connection diverted (Proxifier)" from "answer lost on the way back (security software filtering loopback)". The test server also closes gracefully.

## 0.2.0-alpha.6 – self-test made reliable next to Proxifier

- Second Windows self-test (alpha.5, two runs): failures **varied between runs** (HTTP probe reset with `wsarecv: An existing connection was forcibly closed`, relay passed once and failed once; kill-switch and DNS *simulations* reported "allowed"). Diagnosis: Proxifier intercepts CLUCKIFY's own connections to 127.0.0.1, and the audit wrongly treated a reset connection as "allowed".
- **Simulations now run over in-memory pipes** (`proxy.Server.ServeConn` + `net.Pipe`) – no socket another program can intercept – and an error is reported as *inconclusive*, never as "allowed".
- **Interception detection**: every live probe checks that its exact socket was accepted by CLUCKIFY (recent-accept registry, race-free); if not, probes are *inconclusive* and a new **interception** check fails with the Proxifier fix.
- **Second loop guard independent of the PID**: clients may not ask an endpoint to connect to any CLUCKIFY listener (127.0.0.1/localhost/unspecified + own port) – catches loops even when a redirector hides the original process.
- Tests: 54 passing, stable over 5 `-race` runs; new tests for an in-between forwarder (interception), connect-to-own-endpoint loop, and pipe serving.

## 0.2.0-alpha.5 – fix from the first self-test on Windows

- User's self-test (Proxifier + ProtonVPN): the ProtonVPN-bound endpoint was green throughout (adapter binding, kill switch armed + simulated drop, DNS fail-closed, three blocklists verified). The direct endpoint's **relay test failed with "SOCKS5 reply 0"**: the connection was accepted but the test data never arrived.
- Diagnosis: consistent with Proxifier redirecting CLUCKIFY's own outbound connection back into CLUCKIFY. The alpha.4 loop exemption for self-tests was keyed on the **destination**, so the redirected copy (same destination, CLUCKIFY's PID) was wrongly exempt – a loop could form and "no loop seen" was reported.
- Fix: the exemption is now keyed on the **exact client socket** opened by the self-test; every other own-process connection is refused as a loop and counted. The relay check now explains the likely cause and the Proxifier rule. Test added.
- UI: self-test note no longer clipped in Danish; wider result column.

## First real-Windows test (user report, 2026-12-17)

- ✅ Blocklists, Proxifier → CLUCKIFY and Chrome through it work.
- ⚠ The PC froze once and needed a hard reset; cause unknown. Most plausible contributor: **Proxifier redirecting CLUCKIFY's own outbound connections back into CLUCKIFY** (a proxy loop that multiplies connections). CLUCKIFY itself is user-mode only and installs no drivers. Mitigation shipped in alpha.4 (loop protection) + documented Proxifier rule `Cluckify.exe → Direct`.

## 0.2.0-alpha.4 – CLUCKAUDIT v1 + loop protection (checkpoint 4)

- [x] **Proxy loop protection**: a client connection owned by CLUCKIFY's own process is refused (reason tells the user to add the Proxifier rule), with a rate-limited notification.
- [x] `internal/audit`: per-endpoint live self-tests reporting **Verified / Assumed / Not protected / Failed / Info** – exposure (loopback), SOCKS5 + HTTP answer, end-to-end relay, direct-connection refusal, upstream reachability, **simulated dead upstream** (fail-closed), adapter binding, kill switch state + **simulated adapter drop**, DNS (Windows / DoH / remote) with optional test query and **simulated DNS failure** (fail-closed), blocklist sample check (side-effect-free `Peek`), missing lists, allowlist mode; global: proxy loops seen, apps bypassing the proxy, TLS statement.
- [x] Simulations use throw-away proxy instances on 127.0.0.1 – the audit never changes configuration or running endpoints (tested).
- [x] UI: new *Self-test* page (run in background, optional DNS test query, colour-coded results, summary line).
- [x] Tests: 51 passing (`-race`).
- [ ] Audit check names/details are English only in this alpha (levels and UI are translated).

## 0.2.0-alpha.3 – CLUCKFILTER v1 (checkpoint 3)

- [x] `internal/filter`: parser for hosts, plain-domain (`*.` wildcards) and adblock-domain (`||example.com^`) formats; cosmetic, URL and `@@` exception rules are skipped (lists may only block); local names (`localhost` …) are never blocked; HTML/error pages and mostly-invalid content are rejected; limits 64 MB / 3 M domains.
- [x] Matching: a listed domain blocks itself and every subdomain; O(labels) map lookup; IP literals never match a domain list.
- [x] Versioned store: `%APPDATA%\Cluckify\lists\<id>\` with `meta.json`, SHA-256 per version, last 3 versions kept, integrity check on load (tampered files are refused), one-click rollback, failed updates never replace the working version.
- [x] Downloads only on user action, HTTPS only (also on redirects), no system proxy, 3-minute timeout, in the background (UI stays responsive).
- [x] Order of evaluation per profile: **own rules → blocklists → default policy** – an Allow rule fixes a false positive.
- [x] Lists are registered globally and enabled per profile; cloning a profile copies its list selection; removing a list removes it everywhere.
- [x] Catalog with licenses shown before the first download: HaGeZi Multi PRO, HaGeZi TIF (GPL-3.0), StevenBlack Unified (MIT + source licenses). OISD intentionally not offered (license unclear).
- [x] UI: new *Blocklists* page (add suggested / own URL / import file, update, roll back, enable/disable, remove, use per profile; entries, date, SHA-256, used-by, status). *Endpoints* shows "N blocklist(s)" and warns "⚠ list not downloaded" – a selected but missing list is never reported as protection.
- [x] Tests: 47 passing (`-race`), incl. format parsing, HTML rejection, rollback + tamper detection, HTTPS-only updates, rule-overrides-list precedence, per-profile isolation.

## 0.2.0-alpha.2 – CLUCKDNS (checkpoint 2)

- [x] `internal/dns`: dependency-free DNS-over-HTTPS client (RFC 8484 POST, ID 0, EDNS(0) padding to 128 bytes), response parser with compression and CNAME chains, A+AAAA in parallel, TTL cache (30 s–1 h, negative caching, size cap). Fuzzed (~144k inputs, no crash).
- [x] Verified presets (Quad9 ×2, Cloudflare, AdGuard ×3, Control D ×3) with **bootstrap IPs**, so the resolver's own name is never looked up in plaintext. No preset is selected by default.
- [x] Per-profile DNS setting (Windows DNS / preset / custom DoH URL, optional plaintext fallback). Each endpoint gets its **own** resolver instance and cache; DoH queries leave through the profile's bound adapter.
- [x] Fail-closed: if encrypted DNS fails, the connection fails – never a silent fallback to Windows DNS (unless the user ticks fallback). Invalid DNS settings stop only that endpoint.
- [x] Upstream profiles keep remote DNS (the local resolver is never used).
- [x] UI: DNS selector on *Profiles*, DNS column and "encrypted DNS" indicator on *Endpoints* (shown only when DoH without fallback, or remote DNS via upstream).
- [x] Tests: 39 passing (`-race`), incl. "resolver failure never falls back to the OS" and "upstream ignores the local resolver".
- [ ] Not verifiable in the build sandbox: live queries to public resolvers (outbound network blocked there). Verify on Windows: profile → DNS "Quad9 Secure", browse via the endpoint, check `on.quad9.net`.

## 0.2.0-alpha.1 – multiple endpoints (checkpoint 1 of the Privacy Gateway MVP)

- [x] Config: endpoints are first-class (`id`, `name`, `listen`, `enabled`, `profile`); automatic migration of the 0.1 `listen` list; validation (unique ids/names/addresses, loopback unless Allow LAN, existing profile); helpers to add/clone/delete endpoints and rename/clone/delete profiles. Cloning an endpoint clones its profile, so settings are independent.
- [x] Profiles: `denyDirect` (fail closed unless upstream or bound adapter) and `logMode` (all / blocked / off).
- [x] `internal/gateway`: one `proxy.Server` per endpoint, reconciled on every config change (start/stop/restart/remove individually), one rule engine per profile, per-endpoint statuses.
- [x] Isolation: start errors are recorded per endpoint; kill switch and stop close only that endpoint's connections; connections are always handled by the endpoint they arrived on.
- [x] Monitor: per-endpoint statistics; connections carry endpoint + profile; per-profile log mode.
- [x] UI: new *Endpoints* page, *Profiles* page (duplicate, direct-connections switch, log mode), profile selector on *Rules*, endpoint column in *Connections*, aggregated header status.
- [x] Tests: 27 tests; new gateway tests prove independence, failure isolation, no direct fallback, and live reconfiguration. Headless smoke test with three endpoints confirmed block / allow / deny-direct per profile.

## Completed

- [x] Repository structure, GPLv3 license, documentation set
- [x] CLUCKPROXY core (`internal/proxy`): HTTP, CONNECT, SOCKS5 (domain/IPv4/IPv6), upstream HTTP and SOCKS5 (with auth, remote DNS), adapter binding, kill switch watcher, connection cap, timeouts
- [x] CLUCKBLOCKER engine (`internal/rules`): host/subdomain/IP/CIDR/port/app matching, first-match ordering, default policy, expiry, hit counters
- [x] CLUCKMONITOR (`internal/monitor`): registry, statistics, events, JSONL logs, retention, privacy mode, search
- [x] Config (`internal/config`): validation (loopback guard), atomic save, corrupt-file backup, DPAPI hook, profile import/export
- [x] Windows integration (`internal/winapi`): TCP/UDP owner tables (v4/v6), process names, client-PID lookup with cache, DPAPI
- [x] Win32 GUI (`internal/gui`): 8 pages, virtual list views, owner-drawn buttons, dark/light theme, tray with notifications, single instance, crash log
- [x] Automated tests: 21 tests incl. end-to-end proxy tests (HTTP, HTTPS tunnel, SOCKS5, rules, default-deny, chaining through a second proxy for both upstream types, fail-closed upstream, kill switch trip/recover, missing bind adapter). All pass with `-race`.
- [x] Windows x64 build (`build.sh`) with icon, manifest (comctl32 v6, asInvoker, DPI-aware) and version info

## Verification gaps (be honest)

- The GUI was **compiled and statically reviewed but not yet run on real Windows**: the build environment's Wine crashed before starting any program. First task for 0.1.1: launch on Windows 10 and 11, walk every page, and check dark mode on list headers and combo boxes.
- Resource usage is estimated, not measured.

## Known issues / limitations

- List view headers may stay light in dark mode on some Windows builds (theme-dependent).
- Plain-HTTP requests use one request per client connection (by design; slight overhead).
- `UDP ASSOCIATE` (SOCKS5 UDP) is not implemented.
- The language change requires a restart.
- No code signing, so SmartScreen warnings are expected.

## Planning added 2026-12-17

- Privacy Gateway brief incorporated: [docs/PRIVACY_GATEWAY.md](docs/PRIVACY_GATEWAY.md) (categorised features, verified DNS presets, blocklist licenses, reusable components), ROADMAP, ARCHITECTURE (planned modules + AD-7…AD-9) and THREAT_MODEL (T13–T20) updated.
- Verification finding: Mullvad's public encrypted DNS was discontinued on 2 Nov 2026 and is excluded from presets. OISD's license is unclear, so it is not suggested.
- CI added: tests + Windows build on every push, automatic GitHub Release once per version.

## Exact next step

1. Run `dist/Cluckify.exe` on Windows 11, configure Firefox with SOCKS5 `127.0.0.1:3686` + "Proxy DNS", browse, block a host from *Connections*, and confirm the block, the notification and the System monitor marking.
2. Fix any UI issues found, then add a GitHub Actions workflow (`go test ./...` + `./build.sh` + checksum) and tag `v0.1.1`.
3. **0.2.0 released.** Next: 0.2.x polish (translate self-test texts to Danish, investigate the transient loopback reset, UI review at 125–200 % DPI) and then 0.3 – optional `cluckify-svc` with WFP for system-wide enforcement, so the "apps outside the proxy" can be protected too.
   History – 0.2 feature-complete: ~~multiple endpoints~~ (alpha.1) → ~~CLUCKDNS DoH~~ (alpha.2) → ~~CLUCKFILTER v1~~ (alpha.3) → ~~CLUCKAUDIT v1~~ (alpha.4). **Next: Windows test round** (UI on 100–200 % DPI, DoH against real resolvers, list downloads, Proxifier with the Direct rule, long-running stability), fix findings, then tag **0.2.0**.
4. Start the 0.3 design note for `cluckify-svc` (WFP dynamic session, named-pipe protocol, rollback tests) before writing any service code.
