# WFP 0.3 – stage B test checklist (Windows)

Stage B lets the service create **one** test rule set, the *canary*: two to four WFP **block** filters whose only condition is

`ALE_APP_ID == C:\Program Files\CLUCKIFY\canary\cluckify-canary-does-not-exist.exe`

That file does not exist, and only administrators could create it. The filters can therefore not affect any real program or system-wide traffic. Stage B tests the **life cycle** of CLUCKIFY's WFP objects (apply, crash, restart, reboot, recovery). It does **not** test whether WFP blocks traffic; that comes in stage C with explicit approval.

**Stage C is not started until every item below has passed on real Windows.** Note any result that needed a second attempt: it counts as *unstable*, not as passed.

Put `Cluckify.exe`, `cluckify-svc.exe` and `cluckify-recover.exe` from the **same release** in one folder. Run commands in an **elevated** prompt (Start → type `cmd` → *Run as administrator*) from that folder. Two commands are used throughout:

- `cluckify-svc canary status`: the service's view (mode, *N of M filters present*, scope check, last event).
- `cluckify-recover --list`: lists CLUCKIFY's WFP objects **without** the service.

## 0. Update the service
- [ ] Tjeneste → **Installer tjeneste (admin)** (this upgrades the installed stage-A service). **Opdater** → "stage B", *Kanariefugl: ikke aktiv*, *omfangstjek OK*.
- [ ] Self-test: *WFP scope: verified*, *WFP canary: info – not active*. Blocklists, proxy and ProtonVPN work as before.

## 1. Blocklist initialisation (no WFP needed)
- [ ] Profiles: select a blocklist that has **not** been downloaded (or temporarily rename its folder in `%APPDATA%\Cluckify\lists\`). Start → the endpoint **stays closed**, the dashboard shows *"… er lukket: blocklist(s) … could not be loaded – endpoint kept closed"*, and one notification. Other endpoints keep running.
- [ ] Deselect or download the list → the endpoint starts.
- [ ] Reboot with "Start CLUCKIFY med Windows": press **Start** while the header says *INDLÆSER BLOKERINGSLISTER …* → the header changes to *(starter bagefter)*, and the proxy starts only after loading, with the lists.

## 2. Safe Recovery
- [ ] `cluckify-svc canary safe` → OK, *Safe Recovery – 2 of 2 filters present*, scope OK. `cluckify-recover --list` shows the CLUCKIFY provider, sublayer and 2 filters (persistent=false).
- [ ] **No real traffic affected:** browse, ProtonVPN connect/disconnect, Proxifier-routed apps, a game/launcher: all exactly as before.
- [ ] **Crash:** Task Manager → Details → end `cluckify-svc.exe` (or `taskkill /f /im cluckify-svc.exe`). Immediately: `cluckify-recover --list` → **no CLUCKIFY objects** (the dynamic session died with the process).
- [ ] Start the service again (`sc start CluckifyService`; Windows does not restart it by itself) → `canary status`: *not active* + **WARNING … ended uncleanly … NOT re-applied**. The self-test shows *WFP recovery: not protected – unacknowledged Safe Recovery reversion*.
- [ ] `cluckify-svc canary remove` → the warning disappears (acknowledged).
- [ ] Repeat with a **clean stop** (`sc stop CluckifyService`): objects gone, warning says *service was stopped* (not "uncleanly").

## 3. Strict Lockdown
- [ ] `cluckify-svc canary strict` → OK, *Strict Lockdown – 4 of 4 filters present* (2 persistent + 2 boot-time), scope OK.
  **Check point:** if it shows *2 of 4* with the two boot-time filters missing, Windows does not enumerate boot-time filters while BFE runs. Report it; that needs a design change before stage C, and must not be "fixed" by hiding it.
- [ ] No real traffic affected (as in 2).
- [ ] **Crash:** end `cluckify-svc.exe` → `cluckify-recover --list` still shows the filters (persistent). Service back → *intact after service start (previous service process ended uncleanly)*.
- [ ] **Service stop:** `sc stop CluckifyService` → filters remain (`cluckify-recover --list`). Start → intact.
- [ ] **BFE restart is not tested** (stopping BFE would also stop Windows Firewall and ProtonVPN's filters).
- [ ] **Reboot** → after login: `canary status` → 4 of 4, *intact*. ProtonVPN and the internet work.
- [ ] **Repair:** with the service stopped, remove a filter outside CLUCKIFY (`netsh wfp` cannot delete filters; skip this unless you have a WFP tool) and start the service → *… missing at service start – repairing* then *repaired*. Optional.

## 3a. No direct mode switching
- [ ] With Strict active: `cluckify-svc canary safe` → refused (*switching directly is disabled; remove the canary first*); `canary status` unchanged, 4 of 4.
- [ ] `cluckify-svc canary remove`, `cluckify-svc canary safe` → 2 of 2. Then `cluckify-svc canary strict` → refused (*switching directly to Strict Lockdown is disabled …*); the Safe canary is **still active** (2 of 2). Clean up with `canary remove`.

## 4. Emergency recovery with the service completely stopped
- [ ] With Strict active: `sc stop CluckifyService` and confirm it is stopped (`sc query CluckifyService` → STOPPED).
- [ ] Note the time stamp of `%ProgramData%\CLUCKIFY\wfp-journal.json` (`dir %ProgramData%\CLUCKIFY`). `cluckify-recover --dry-run` → lists exactly the CLUCKIFY provider, sublayer and 4 filters, **nothing else**; "Dry run: nothing was changed (WFP and the service journal are untouched)". `--list` afterwards shows them still there, and the journal's time stamp is **unchanged**. Repeat `--dry-run` once with no CLUCKIFY objects at all: time stamp still unchanged.
- [ ] `cluckify-recover --remove` → type something other than REMOVE → "Not confirmed – nothing was changed".
- [ ] `cluckify-recover --remove` → type `REMOVE` → *Removed 6 object(s). Verified: no CLUCKIFY WFP objects remain, and the journal records no active rules.* Exit code 0 (`echo %errorlevel%`). Any other text means it is **not** a pass: exit code 4 = removed but not fully verified.
- [ ] **Only CLUCKIFY's objects removed:** `cluckify-recover --all` before and after: the ProtonVPN, Windows Firewall and Microsoft rows have the same filter counts (ProtonVPN counts can change when it reconnects, so compare with the VPN in the same state).
- [ ] Start the service → `canary status`: *not active*, last event *… removed by cluckify-recover*. **The rules must NOT come back** (the service must not "repair" a deliberate removal).
- [ ] `%ProgramData%\CLUCKIFY\recover.log` lists each use (dry run, not confirmed, removed).

## 5. Service start type must not switch Strict off (alpha.7)
Result with alpha.6 (provider linked to the service): `start= disabled` disabled the provider and both persistent filters at once; it stuck through `auto` + reboot. alpha.7 removes the link.
- [ ] Install alpha.7, then `cluckify-svc canary strict` (replaces the old objects) → `cluckify-recover --list`: provider `service=""`, all `disabled=false`.
- [ ] `sc config CluckifyService start= disabled` → `cluckify-recover --list`: still all `disabled=false`. Reboot → still `disabled=false`, 6 objects.
- [ ] `sc config CluckifyService start= auto`, `sc start CluckifyService`, `cluckify-svc canary status` → 4 of 4, no DISABLED.
- [ ] Clean up: `cluckify-svc canary remove`.

## 6. Unauthorized changes
- [ ] **Non-elevated** prompt: `cluckify-svc canary strict` → refused ("needs administrator rights").
- [ ] (Optional, PowerShell as normal user) send `{"v":1,"op":"canary-strict"}` + newline to the pipe → `"ok":false`, *requires an elevated (administrator) client*; `service.log` shows *rejected request*.
- [ ] As a normal user, try to edit `%ProgramData%\CLUCKIFY\wfp-journal.json` → access denied. (An admin who edits it makes the integrity check fail: the service then takes no automatic action and reports *journal unusable*.)

## 7. Uninstall
- [ ] With Strict active: **Afinstaller tjeneste** → refused, *remove them first with "cluckify-svc canary remove"*. Nothing changed.
- [ ] `cluckify-svc canary remove`, then uninstall → *no CLUCKIFY WFP objects exist*, removed.

**Report:** the output of `canary status`, `cluckify-recover --list` / `--all` at each step, the self-test, and anything unexpected, especially any change in normal traffic.
