**CLUCKIFY 0.3.2-rc.2 – Privacy Gateway for Windows 10/11 (x64)**

Download `Cluckify.exe` below and run it. No installer, no drivers, no telemetry. The optional WFP service
(`cluckify-svc install`, administrator) is only needed for program locks.
Windows SmartScreen may warn because the file is not code-signed: *More info → Run anyway*.
Verify the download with `Cluckify.exe.sha256`.

### 0.3.2-rc.2 – test version: CLUCKMIRROR
**Only `Cluckify.exe` changed** – the service does not need to be reinstalled.

**CLUCKMIRROR – look-alike domains** (new page in the menu). The proxy sees the name of every site a program goes to.
CLUCKMIRROR compares it with *your* list of important domains (starts with mitid.dk, borger.dk, skat.dk, sundhed.dk,
e-boks.dk, Proton, GitHub, Filen and Bitwarden – add your bank):
- **Blocked:** look-alike characters – `rnicrosoft.com` ("rn" looks like "m"), `gіthub.com` with a Cyrillic "і",
  `pr0ton.me`, also when hidden as punycode (`xn--…`).
- **Reported, allowed** (or blocked with *block all*): the name used elsewhere – `mitid-dk.com`,
  `mitid.dk.refund-now.net` – or one letter off a long name – `borgr.dk`.
- Every notice says *why*: *"rnicrosoft.com looks like microsoft.com but is not ("rn" looks like "m")"*.
- **Approved names** for harmless sites that get caught, and **Try a name** to see what would happen.
- Local only: no lists from anyone else, no lookups. It only knows your list and only checks names – it cannot spot
  a fake of a site you did not list, or a real site that was hacked.

### 0.3.2-rc.1 – test version
Small test version on top of 0.3.1. **Only `Cluckify.exe` changed** – the service does not need to be reinstalled.
- **The ghost window is caught.** Twice in a week an old `Cluckify.exe` kept running in the tray after the file had
  been replaced, and showed old pages and an old version on *About* while the service was new. Now the *Service* and
  *About* pages say it plainly when this window is older than the service: *close it (also in the tray) and start
  Cluckify.exe from the new folder*.
- **About text brought up to date.** It still said CLUCKIFY cannot block programs that ignore the proxy – the
  optional service can, for up to 4 chosen programs. It now also says plainly: no system-wide kill switch yet, and
  CLUCKIFY never changes or overrides Windows Firewall or other security software.

### 0.3.1 – stable
The same build as **0.3.1-rc.9**, only the version number changed. It ran through the day on the owner's PC –
including a Windows restart, a trusted self-update of a locked program and an unsigned replacement – without problems.
**Both `Cluckify.exe` and `cluckify-svc.exe` changed since 0.3.0:** replace both and reinstall the service from the
Service page. Your locks are remembered and put back.

**What 0.3.1 brings** (details in the rc notes below):
- **Locks come back by themselves after a clean stop** (shutdown, restart, service update) – Safe Recovery only puts
  them back after a *clean* stop; after a crash you decide. The short unprotected window at startup is measured and
  shown (owner's PC: 7 s after Windows started), and a program that was already running is named – *restart it*.
- **Locks say what they really are:** enforced, verified, remembered, ended – never "locked" before the filters are in place.
- **Trusted updates:** a signed self-update (Firefox, Chrome, PuTTY …) keeps its lock without a red alarm, but only
  when Windows verifies the new signature offline and it comes from the same subject **and** issuing authority. An
  unsigned or differently signed file keeps the integrity warning.
- **Locks survive a service reinstall** (remembered, *Put locks back*), **Update all** for block lists, list age.
- **Dashboard: Where does the traffic go?** per port, **CLUCKAUDIT names who keeps loopback open** (measured:
  ProtonVPN's own hard loopback permit), DNS sinkhole answers named, **Export / Import settings**.
- **Morning paper page** (The Morning Cluck, read-only) and **Check for update** (off by default, nothing installed).

Honest limits as in 0.3.0 (one maintainer, one test PC, mostly AI-written, not code-signed, no system-wide kill switch yet).

## Release candidates for 0.3.1

### 0.3.1-rc.9 – test version
**Both files changed.** From the owner's first rc.8 run:
- The startup-window note listed every Firefox process by PID and was cut off. It now says *"firefox.exe (12 processes)"*.
- It also said "2326 s after Windows started" when it was the **service** that restarted (installing rc.8). It now tells the
  two apart: *"when the service started again (Windows has been running 38 min)"* – and the dashboard explains that
  connections opened while the service was away are not covered until the program is restarted.
- Dashboard *Where does the traffic go?*: two lines per port, so a long lock state no longer cuts off the next port.
- **rc.8 verified by the owner:** after installing the new service, Firefox was locked again automatically and shown as
  *locked (enforced, 5 of 5 filters) · verified*; CLUCKIFY correctly reported that Firefox had been running before the
  lock came back.

### 0.3.1-rc.8 – test version
**Both `Cluckify.exe` and `cluckify-svc.exe` changed.** Test plan: docs/TEST_SAFE_STARTUP.md.
- **Safe locks come back after a clean stop** (owner's choice). After a shutdown, restart or service stop the service
  puts the Safe Recovery locks back by itself when it starts. After a crash or kill it does not – then you decide, as
  Safe Recovery promises. Between shutdown and that moment the program is not locked; that window is documented,
  measured (seconds after Windows started) and shown.
- **Startup race made visible.** WFP does not cut connections that are already open. If a locked program started
  before its lock came back, CLUCKIFY names it – *"was already running when its lock came back … restart it"* – until
  it is restarted. For programs that must never be online unlocked: Strict Lockdown.
- **Locks show what they really are.** *Where does the traffic go?* says per lock: *enforced (5 of 5 filters)*,
  *verified* (its traffic went only to its port), *running since before the lock – restart it*, *NOT enforced*,
  *lock ended – NOT active* or *only remembered – NOT active*. Never "locked" before the filters are in place.
- **Trusted updates.** A Firefox/Chrome self-update no longer raises the red "PROGRAM FILE CHANGED" when the new file
  carries a valid signature – verified offline by Windows (WinVerifyTrust, revocation lookups off) – from the same
  subject **and** issuing certificate authority as when it was locked. Anything else keeps the red warning, with the
  reason. The lock stays in force either way.
- **rc.7 verified by the owner:** remembered locks (Put locks back after the PC was off overnight) and the routes view.

### 0.3.1-rc.7 – test version
Only `Cluckify.exe` changed (the rc.6 service stays).
- **A DNS filter's "blocked" answer is named as such.** When AdGuard DNS, Quad9 or another filter blocks a name, it
  answers 0.0.0.0. CLUCKIFY still refuses the connection, but now says *"the DNS answer was 0.0.0.0/:: – the name
  is blocked by the DNS provider (sinkhole)"* instead of calling it a local address (seen with Firefox's
  merino.services.mozilla.com – the address-bar suggestion service).
- **Remembered locks survive an uninstall started from CLUCKIFY.** Uninstalling removes the locks a moment before
  the service disappears; CLUCKIFY no longer mistakes that moment for "you removed your last lock".

### 0.3.1-rc.6 – test version
**Both `Cluckify.exe` and `cluckify-svc.exe` changed** (the service now reports other software's hard loopback rules).
- **Dashboard: "Where does the traffic go?"** One line per running port – the way out (e.g. *out via ProtonVPN
  (bound)*), kill switch, DNS (encrypted or NOT) and the programs locked to it.
- **CLUCKAUDIT names who keeps loopback open.** Measured on the owner's PC: the loopback gap comes from
  *ProtonVPN permit IPv4 loopback*, a hard permit in ProtonVPN's kill switch, which wins over CLUCKIFY's soft blocks.
  The self-test now finds such rules and says so: *cause: ProtonVPN permit IPv4 loopback (ProtonVPN Dynamic
  Provider) – … CLUCKIFY does not override other software's rules.*
- **Export / Import settings** (About page): one file with profiles, ports, block-list addresses, rules and remembered
  locks – never proxy passwords. Import checks the file, asks, keeps a backup of your current settings, and closes
  CLUCKIFY so you start it again with the new settings. For a new PC, or after one got grilled.

### 0.3.1-rc.5 – test version
- **Fix:** rc.3/rc.4 showed raw text keys instead of words in a few places – the dashboard note after a lock was
  put back (`svc.lost.again%!(EXTRA …)`, found by the owner), the *Update all* button, the list age and the Morning
  paper folder button. The translations were missing. A new test now checks that every text the window asks for
  exists in both English and Danish, so this cannot ship again.
- Only `Cluckify.exe` changed.

### 0.3.1-rc.4 – test version
- After a lock was put back, the old note *"the lock of firefox.exe ended because the service was stopped"* no longer
  shows as NOT PROTECTED: when every program in it is locked again, CLUCKAUDIT shows it as Info and the dashboard as a
  calm line – still with **Acknowledge** to clear it.
- **rc.3 verified by the owner:** service reinstalled at rc.3, Firefox locked again (5 of 5 filters, enforcement
  verified), "Update all", new Service page title, no ghost text. CLUCKIFY warned that Firefox was no longer locked
  after the reinstall. Not yet verified: the **Put locks back** button (remembered locks) – this rc is the test:
  start the new `Cluckify.exe` first, then reinstall the service with the new `cluckify-svc.exe`, and look at the dashboard.

### 0.3.1-rc.3 – test version
**Both `Cluckify.exe` and `cluckify-svc.exe` changed** (the service has a new `app restore` command): replace both
and reinstall the service from the Service page as usual. That also tests the first point:
- **Locks are remembered across a service reinstall.** CLUCKIFY keeps a copy of which programs the service
  blocks or locks (path, port, policy – never filters). If they are gone after a reinstall, or changed while
  CLUCKIFY was closed, the dashboard shows a critical line *"You had 2 locks … they are NOT active now"* with
  **Put locks back (admin)** – one UAC prompt – and **Forget them**. Removing your last lock yourself while the
  service runs is simply forgotten, no nagging. The uninstall confirmation now says this.
- **Block lists: "Update all"** updates every enabled list with a download address, and the *Updated* column shows
  the age ("· 6 days ago"), counting a later check that found the same content.
- **Service page:** the title no longer says "system-wide" (that is stage F) – it protects the programs you choose.
  The window and its texts are fully repainted after every resize, against ghost text beside wrapped labels.
- **Morning paper:** the folder button says "Open paper folder", and the footer reads "The Morning Cluck (via CLUCKIFY …)".
- **rc.2 verified by the owner:** the Morning paper page (first real paper, 15 minutes).

### 0.3.1-rc.2 – test version
- **New page: Morning paper (The Morning Cluck).** Start a read-only watch – 15 minutes, 1 hour, 3 hours or until
  you stop it – and read the paper right on the page: connections per program (internet / local network / the PC
  itself), new listening ports, programs that started, sleep gaps and what the paper cannot see. It blocks,
  changes and sends nothing. Same engine and folder as `cluck.exe` from
  [The Morning Cluck](https://github.com/caffinatedchicken/TheMorningCluck); a watch still running when CLUCKIFY
  closes is ended cleanly. Not yet verified on Windows.
- The sidebar buttons get a little smaller in low windows so all 15 pages fit above the start button.
- **rc.1 verified by the owner:** update check and the loopback row.

### 0.3.1-rc.1 – test version
From the owner's first day with 0.3.0. **Not yet verified on Windows** – please test.
- **Check for update:** a button on the dashboard asks GitHub whether a newer release exists and opens its
  release page. Optional "check when CLUCKIFY opens" in Settings, **off by default**. Sends only the
  User-Agent `CLUCKIFY`; nothing is downloaded or installed (self-install comes with signed releases).
  Test versions are offered only when you run a test version.
- **CLUCKAUDIT – loopback:** a new row *WFP proxy loopback*. Measured on 0.3.0: a program locked to a port can
  still reach other programs on the same PC (127.0.0.1). The row now says so – NOT PROTECTED with the address
  and program it reached (e.g. `127.0.0.1:8000 → powershell.exe`), otherwise an Info line that loopback is not
  covered. Never a pass.
- **CLUCKAUDIT – no false alarm for a program talking to itself:** loopback pairs where both ends are the same
  process are no longer reported as a bypass. A fresh lock with a bypass adds a hint to restart the program
  (connections opened before a lock keep running).
- **Block lists:** an update that downloads the same file again no longer creates a new version; it is shown
  as *unchanged*.
- Known: reinstalling the service removes all locks – lock your programs again afterwards.

The service is unchanged since 0.3.0; only `Cluckify.exe` needs replacing.

### 0.3.0 – stable
The same build as **0.3.0-rc.5**, only the version number changed. It ran through the rc week on the owner's
PC without a service crash and passed the release check in a clean Windows Sandbox: upgrade from
0.3.0-alpha.24 with settings kept, DoH and block lists, clean uninstall (no CLUCKIFY WFP objects left,
third-party filters untouched) and reinstall.

**What 0.3 brings** (details in the rc and alpha notes below):
- **Optional WFP service, stages A–E verified on Windows** (with ProtonVPN, Windows Firewall, ESET and AdGuard):
  block programs you choose, or **lock a program to one CLUCKIFY port**, under Safe Recovery or Strict
  Lockdown, with file-identity checks, tamper repair and emergency recovery.
- **CLUCKAUDIT** self-test that says *verified*, *simulated*, *unstable* or *assumed* – never a green tick it cannot back up.
- Encrypted DNS (DoH, fail-closed), block lists per profile, kill switch, adapter binding.
- User guide: [English](https://github.com/caffinatedchicken/Cluckify/blob/main/docs/GUIDE.md) · [dansk](https://github.com/caffinatedchicken/Cluckify/blob/main/docs/GUIDE_DA.md).

**Honest limits:** one maintainer and one test PC; mostly AI-written code, tested but not independently
reviewed; not code-signed. Programs that are neither proxied nor locked go around CLUCKIFY (the self-test
counts them). Redirecting network drivers (measured: Proxifier) can take traffic first; IPv6, LAN and QUIC
blocking are not measured. No system-wide kill switch yet (stage F). Read the
[honest status](https://github.com/caffinatedchicken/Cluckify#honest-status) before relying on it.

## Release candidates

### 0.3.0-rc.5
Layout only, from the owner's rc.4 check of the Blocklists page:
- In a narrower window the **Profile** selector and **Use / stop using** were pushed off the right edge – they now move onto their own line when there is no room.
- The explanation above the list shows its third line (it was cut after two).
Only `Cluckify.exe` changed.

### 0.3.0-rc.4
Text only, from the owner's rc.3 check of the profile page: four more labels in the right column were cut – two of them right at "not recommended" / "recommended". Shortened so they fit; meaning kept. Only `Cluckify.exe` changed.

### 0.3.0-rc.3
Text and layout only – found on the owner's screenshot of the profile page during the rc week. Nothing else changed.
- The DNS note on the profile page is shown in full: its last line – programs that resolve names themselves go **around** the encrypted DNS – was cut off.
- "Allow direct internet connections …" wraps onto two lines instead of being cut.
- "Bind outgoing traffic to adapter:" is now "Bind to adapter:" so the label fits.
- The note under the CLUCKGUARD templates no longer runs past the right edge.
- Only `Cluckify.exe` changed; the service can stay.

### 0.3.0-rc.2
- The dashboard's integrity warnings are now headed "Integrity warning" – before, every one said "Strict Lockdown filters were missing or disabled", even a changed-file warning for a Safe lock. Only `Cluckify.exe` changed; the service from rc.1 can stay.

### 0.3.0-rc.1 – release candidate for 0.3
Stages A–E of the optional WFP service are verified on Windows (with ProtonVPN, Windows Firewall, ESET and AdGuard): block programs you choose, or **lock a program to one CLUCKIFY port**, under Safe Recovery or Strict Lockdown. First app verified end to end: MANTRA 0.57 locked to 127.0.0.1:3687. **New user guide:** [docs/GUIDE.md](https://github.com/caffinatedchicken/Cluckify/blob/main/docs/GUIDE.md) · [dansk](https://github.com/caffinatedchicken/Cluckify/blob/main/docs/GUIDE_DA.md) – including known limits. The system-wide kill switch and CLUCKTREE (stage F) come in a later release.
- Integrity and recovery warnings from the service are now shown in Danish too.
- After you remove a lock, its file-change warning no longer claims the lock still applies.
- *Re-apply ended Safe rules* is greyed out unless there is something to re-apply (so it is not mistaken for *Lock*).
- The service log says "bound … to PORT" for Strict locks instead of "blocked".
- Test script: clears Windows' DNS cache first, warns about fake loopback DNS answers (left by Proxifier), and reports a slow refusal (seconds instead of milliseconds) as N/A – it was not CLUCKIFY that refused.
- **Reinstall the service** (`cluckify-svc uninstall`, then `cluckify-svc install` from the new folder).

### What's new in 0.3.0-alpha.24
- **Fixed a rare crash of the CLUCKIFY service** when a program was blocked or locked (a memory-alignment bug in the bundled WFP library). **Reinstall the service.**
- The stage E test script reports direct-connection tests as N/A (with the reason) when direct connections do not work on the PC even without a lock.

### What's new in 0.3.0-alpha.23
- The "lock may be bypassed" warning only appears while Proxifier (or similar software) is actually running – its filters stay registered after it is closed.

### What's new in 0.3.0-alpha.22
- **Found in testing:** with Proxifier running, a program locked to a CLUCKIFY port could still reach the internet directly – Proxifier's driver takes the connection first. CLUCKIFY now warns about this (self-test, dashboard, test script) whenever programs are locked while Proxifier, AdGuard, WinDivert or similar software is active. It never changes that software itself.
- The stage E test script checks for such software before it starts and logs curl's errors cleanly.

### What's new in 0.3.0-alpha.21
- Guided stage E test script `stage-e-test.ps1`: runs the repetitive curl/nslookup tests, asks before every administrative step, cleans up and writes a result file to the desktop.
- *Acknowledge warnings* also clears the list of ended Safe rules. Reinstall the service.

### What's new in 0.3.0-alpha.20
- The self-test judges a locked program from what it did during the last 30 minutes (sampled every 5 s while CLUCKIFY runs), not only from a short snapshot – programs that fetch quickly and then work from a cache are no longer missed.
- Locking a program again clears its "ended (Safe)" entry; the recovery line in the self-test is in your language. Reinstall the service to get the first part.

### What's new in 0.3.0-alpha.19
- Self-test: a program locked to a port is no longer reported as "unexplained WFP objects"; an idle locked program is "no connections observed" instead of "not running"; connections are sampled over a few seconds.
- Clearer message when a program already has a rule. Reinstall the service to get it.

### What's new in 0.3.0-alpha.18 – WFP stage E: application proxy enforcement (test release)
- **Lock a program to one CLUCKIFY port** (service, admin; Safe Recovery or Strict Lockdown): it may then only connect to that port. Direct internet, the local network, direct DNS, UDP/QUIC, IPv6 and other CLUCKIFY ports are blocked; the proxy also refuses it on every other port (identity = the program, not the port).
- This is **enforcement, not routing**: set the program to use its port (SOCKS5 with remote DNS, or HTTP). Otherwise, or when the port is stopped, it has no network access – no fallback, with a clear warning.
- From the Systemmonitor (select a connection → *Lock selected program …*) or Service → *Lock program …*; the program file is fingerprinted and a change raises a critical warning.
- The self-test reports enforcement from what the program actually does (Windows' connection table), not just from the rules.
- **Reinstall the service** from the extracted release folder. Checklist: docs/WFP_STAGE_E_TEST.md. Stage F is not started until stage E has passed on Windows.

### What's new in 0.3.0-alpha.17 – WFP stage D verified on Windows
- Strict Lockdown for chosen programs passed all stage D tests on real Windows (crash, stop, disabled service, restarts, tamper repair, unlock, emergency recovery, ProtonVPN and Windows Firewall untouched).
- Fixed: the emergency tool and "Canary: remove" no longer drop unacknowledged loss / integrity warnings; only *Acknowledge warnings* clears them. **Reinstall the service** to get this fix.

### What's new in 0.3.0-alpha.16
- Fixed: an uninstall run from the install folder made Windows delete the service at the next restart – also a newer version installed afterwards. Installing now cancels such leftovers (only for CLUCKIFY's own files), and uninstall no longer leaves one. **Reinstall the service** from the extracted release folder.
- The service starts after the Windows Base Filtering Engine.

### What's new in 0.3.0-alpha.15 – WFP stage D (test release)
- **Strict Lockdown for a program you choose** (service, admin): persistent + boot-time filters – the block stays through service crashes, service stops and Windows restarts until you unblock it. Safe Recovery stays available as a separate policy; the two never mix.
- The service checks Strict Lockdown filters every 30 s and at start; if they were removed or disabled, it puts them back and raises a critical warning.
- Unblock in the GUI/CLI; the emergency tool `cluckify-recover --remove` always works, also with the service stopped, and the block is not re-created afterwards.
- **Notifications:** four separate categories (information, blocked connections, security events, critical warnings). Critical warnings are on by default and independent of the others; repeats are grouped; unresolved critical warnings stay on the dashboard with an acknowledge button.
- **Reinstall the service** from the extracted release folder. Test checklist: docs/WFP_STAGE_D_TEST.md. Stage E is not started until stage D has passed on Windows.

### What's new in 0.3.0-alpha.14
- Unblocking the last program closes the WFP session, so uninstall no longer sees 2 leftover objects.
- A program block still works after the emergency tool removed CLUCKIFY's objects while the service ran.
- Installing from the install folder no longer fails on cluckify-recover.exe; the install shows the version. **Reinstall the service** (run the install from the extracted release folder, not from Program Files).

### What's new in 0.3.0-alpha.13
- "Canary: remove" now reports the program blocks it lifted instead of "0 objects removed". **Reinstall the service.**

### What's new in 0.3.0-alpha.12
- Fixed: "Block program …", "Unblock program …" and profile Import/Export opened no file dialog.

### What's new in 0.3.0-alpha.11 – stage C test fixes
- The warning when a program block ends (service stopped or crashed) now also appears if the service dies right after the block, and it is shown in Danish with the program names. **Reinstall the service** to get the new wording.
- Stage C test results on Windows: direct, established, UDP and proxy-detour traffic of a blocked program is stopped, also with ProtonVPN connected.

### What's new in 0.3.0-alpha.10 – crash diagnostics
- The service crashed once during the stage C test without leaving a trace. It now writes crash reports to `%ProgramData%\CLUCKIFY\crash.log`, and an error inside one request is logged and answered instead of stopping the service. **Reinstall the service** (Tjeneste → Installer tjeneste) to get it.

### What's new in 0.3.0-alpha.9 – fix from the stage C test
- **A blocked program can no longer slip out through CLUCKIFY's own proxy.** The Windows test showed that with ProtonVPN connected, a blocked program could still reach the proxy over the local loopback connection. The proxy now refuses programs the service has blocked, whatever the VPN does. Only Cluckify.exe changed.

### What's new in 0.3.0-alpha.8 – WFP stage C (test version)
- **Block a program completely (optional service):** Tjeneste → *Bloker program* → choose an .exe. It can then neither connect out nor accept connections (IPv4/IPv6). Up to 4 programs; never CLUCKIFY itself or critical Windows programs.
- **Safe Recovery:** if the service stops or crashes, the block ends – CLUCKIFY tells you at once (one notification + dashboard line) and never re-applies it silently.
- Self-test shows the rules as *verified* and the actual blocking as *assumed* until you have tested it (checklist: docs/WFP_STAGE_C_TEST.md). **Not yet verified on Windows.**

### What's new in 0.3.0-alpha.7 – stage B fixes from the Windows test
- **Strict Lockdown can no longer be switched off by changing the service's start type.** The Windows test showed that "disabled" made Windows deactivate the Strict rules at once (and it stuck after a reboot). Strict now ends only with *Kanariefugl: fjern* or the emergency tool, and the service repairs deactivated rules and says so.
- The log says who removed the rules; the emergency tool says REMOVE must be in capital letters; installation verifies the copied files and warns if the emergency tool is missing.

### What's new in 0.3.0-alpha.6 – stage B review fixes (test version)
- **Emergency recovery is safer:** `cluckify-recover --dry-run` really changes nothing (also not the service journal). `--remove` records the unlock *before* deleting anything, so an interrupted recovery can never bring Strict Lockdown rules back; if the journal cannot be updated it says so and does not claim success (exit code 4).
- **No direct switch between Safe Recovery and Strict Lockdown** – remove the canary first. A refused switch leaves the current rules as they are.
- Still stage B (canary for a non-existent program only). Not yet verified on Windows.

### What's new in 0.3.0-alpha.5 – WFP stage B (test version)
- **Blocklists fail closed:** if a list the profile needs cannot be loaded (not downloaded, missing, damaged), that endpoint stays **closed** and the dashboard says why – it no longer runs without the list. Pressing Start while lists are still loading after boot now waits for them.
- **Stage B – canary tests (optional service):** the service can add one test rule set that blocks only a **program that does not exist** – no real application or other traffic is filtered. It is used to test *Safe Recovery* and *Strict Lockdown* through crashes, service restarts and reboots, and emergency recovery.
- **cluckify-recover --remove** works with the service stopped: shows exactly CLUCKIFY's objects, asks you to type REMOVE, removes only those (never ProtonVPN, Windows Firewall or others) and verifies.
- Self-test: *WFP scope*, *WFP canary*, *WFP recovery*. Test checklist: docs/WFP_STAGE_B_TEST.md. **Not yet verified on Windows.**

### What's new in 0.3.0-alpha.4
- **Faster start:** the window/tray icon appears immediately; large blocklists load in the background ("LOADING BLOCKLISTS …") and the proxy starts right after – never without its lists.
- WFP stage A confirmed on Windows (read-only service survives reboots, changes nothing).

### What's new in 0.3.0-alpha.3
- **Start CLUCKIFY with Windows** (Profiles page): starts quietly in the notification area with the proxy running – so Proxifier always finds CLUCKIFY after a restart. No admin rights; visible and removable in Task Manager → Startup.

### What's new in 0.3.0-alpha.2
- **Clear kill-switch message instead of a notification flood:** when a port blocks because the VPN is not connected, you get **one** notification saying so and what to do, a red line on the dashboard and in the tray tooltip, and one notification when traffic flows again. Refused connections are no longer announced one by one.
- Service hardening (no busy loop on pipe errors, log size cap) and consistent "stage A (read-only)" wording.
- README: troubleshooting "no internet after a restart" with Proxifier.

### What's new in 0.3.0-alpha.1 – WFP stage A (test version, read-only)
- **Optional CLUCKIFY service** (`cluckify-svc.exe`) – the first step towards system-wide protection. **Stage A only reads** the Windows Filtering Platform: which WFP filters exist (ProtonVPN, Windows Firewall, other software) and the Windows Firewall profiles. **It changes nothing in your network.**
- New page **Tjeneste (WFP)**: install/uninstall (one UAC prompt), status, provider list.
- **cluckify-recover.exe** – standalone emergency tool (stage A: list only).
- Self-test: *WFP service* and *WFP objects* checks.
- **Cluckify.exe alone works exactly as before** (portable proxy mode). To try the service, put all three .exe files in one folder. Test checklist: docs/WFP_STAGE_A_TEST.md.

### What's new in 0.2.5
- **LEARNING page** – profiles with LEARNING on list every connection that no rule or blocklist decided. You decide: *Allow 5 min*, *Allow this session*, *Allow always*, *Block always* or *Ignore*. Nothing is approved automatically.
- **New templates** on the Profiles page: **LEARNING** (allow and list) and **LOCKDOWN** (block everything not allowed, STRICT port/LAN limits, approve on the Learning page).
- **Notifications: All / Important only / Off** (Profiles page, replaces the old checkbox).

### What's new in 0.2.4
- **Stricter self-test:** a simulation now only counts as "refused" when CLUCKIFY itself refused. Before, a test answer lost on the way back (Windows loopback reset) was counted as a refusal – which showed up as a false "CLUCKBAN release: failed" and could in theory have let a refusal check pass.

### What's new in 0.2.3
- **CLUCKBAN fix (found in the first Windows test):** with Proxifier, CLUCKIFY only sees *Proxifier.exe* – so a quarantine cut off everything routed through Proxifier. Browsers have the same problem: any web page can make them try forbidden ports. **Browsers and Proxifier now only get a warning** ("Warning only" in the list + notification) and are never blocked, unless you explicitly opt in. Other programs are quarantined as before.
- Quarantine details and notifications in Danish; new status column.

### What's new in 0.2.2
- **New page "Protection"** with two tiers that apply to **all** endpoints:
- **HARD DENY** – rules that block before everything else; no allow rule, list or profile can override them. **"Block everywhere"** on the Connections page is a one-click emergency block (asks first). Each rule needs a host, port or program.
- **CLUCKBAN** (opt-in) – a program that keeps trying forbidden ports, local-network addresses or sends invalid proxy requests is quarantined on all endpoints (default: 10 violations in 60 s → 10 minutes). Ordinary blocklist and rule hits **never** count. The reason is shown, you get a notification, and you can release it at once or exclude it permanently. CLUCKIFY and Windows system processes are never quarantined. Purely defensive.
- Self-test: HARD DENY priority and CLUCKBAN quarantine / release / "blocklist hits don't count" are checked by simulations.

### What's new in 0.2.1
- **Honest self-test levels** – new **✓ simulated** (proven in an isolated simulation of the same code) and **⚠ unstable** (passed only after retries – something on the PC reset the connection). Retries no longer hide instability. A simulation only counts if it was refused *for the reason being tested*.
- **Self-test in Danish** – all check names and results follow the UI language.
- **CLUCKGUARD (program protection, per profile)** – *Allowed ports* (e.g. `80,443`) and *Block local network addresses*. Checked before every rule and list, so an allow rule cannot open other ports. Host names that resolve to local addresses are refused too (DNS-rebinding protection). Templates **NORMAL** and **STRICT** on the Profiles page. The endpoint status shows "ports … only" / "no local network".

Note: with STRICT, the live relay self-test (which uses a local test address) shows *info*; the guard itself is checked by three simulations.

### What's new in 0.2
- **Endpoints** – several independent local proxies (HTTP · HTTPS · SOCKS5), e.g. `3686` everyday · `3687` VPN only. Create, clone, rename, enable/disable and delete them; each has its own profile, statistics and protection status. A failing endpoint never affects the others, and traffic never falls back to another profile. Localhost-only by default.
- **Profiles** – per endpoint: rules, upstream proxy, adapter binding, kill switch, "allow direct internet" (untick for VPN-only, fails closed), log level, DNS and blocklists. Duplicate, rename, import/export.
- **CLUCKDNS** – encrypted DNS (DoH) per endpoint with verified presets (Quad9, Cloudflare, AdGuard, Control D) or your own URL. Fail-closed: no silent fallback to unencrypted DNS. Remote DNS when an upstream proxy is used.
- **CLUCKFILTER** – blocklists per profile (HaGeZi Multi PRO, HaGeZi Threat Intelligence Feeds, StevenBlack, your own HTTPS URL or a file). Downloads only when you click; license shown first; SHA-256, last 3 versions kept, one-click rollback. Your own Allow rules always win over lists.
- **CLUCKAUDIT** – Self-test page: live tests and safe in-memory simulations (dead upstream, VPN drop, DNS failure), reported as ✓ verified / assumed / ⚠ not protected / ✗ failed. Detects when another program intercepts CLUCKIFY's connections.
- **Loop protection** – refuses connections that come back into CLUCKIFY (e.g. via Proxifier). With Proxifier, add the rule `Cluckify.exe → Direct` first in the list.

Verified on real Windows (ProtonVPN + Proxifier): endpoints, adapter binding, kill switch incl. simulated drop, DoH via Quad9, three blocklists, interception and loop checks – **0 failed** in the final self-test, with and without Proxifier.

### Included since 0.1
- CLUCKPROXY: HTTP / HTTPS (CONNECT) / SOCKS5, IPv4 + IPv6, upstream chaining (HTTP/SOCKS5 with auth), no TLS interception ever
- CLUCKBLOCKER: rules per app, host, IP/CIDR and port; allowlist/blocklist mode; temporary rules
- CLUCKMONITOR: live connections, system-wide view marking non-proxied traffic as *not protected*, optional private logs
- Native Win32 UI, dark/light theme, tray, English + Danish

### Known limitations
- Only apps that use an endpoint are filtered – system-wide enforcement (WFP) is planned for 0.3
- On some Windows systems CLUCKIFY's error answers on loopback are occasionally reset; the self-test retries and reports it as *unstable*

Full details: [DEVELOPMENT_STATUS.md](https://github.com/caffinatedchicken/Cluckify/blob/main/DEVELOPMENT_STATUS.md) · [SECURITY.md](https://github.com/caffinatedchicken/Cluckify/blob/main/SECURITY.md)
