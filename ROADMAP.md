# Roadmap

## ✅ 0.1 – Proxy MVP (this release)
- CLUCKPROXY: HTTP, HTTPS CONNECT and SOCKS5 on one port, IPv4/IPv6, upstream HTTP/SOCKS5 chaining with auth, adapter binding, fail-closed
- CLUCKBLOCKER (proxy-level): app/host/domain/IP/CIDR/port rules, allowlist/blocklist mode, temporary rules, profiles, import/export, kill switch
- CLUCKMONITOR: live proxied connections, system-wide read-only view with "not protected" marking, logs with retention and privacy mode
- Native Win32 UI, dark/light theme, tray, English/Danish

> Detailed plan for the Privacy Gateway modules (CLUCKDNS, CLUCKFILTER, CLUCKAUDIT, CLUCKCLOAK, CLUCKCOMPANION) with feature categories, verified DNS presets and blocklist licenses: [docs/PRIVACY_GATEWAY.md](docs/PRIVACY_GATEWAY.md).

## 0.1.x – Confidence
- Test on real Windows 10 22H2 and Windows 11 24H2 hardware (DPI 100–200 %, dark/light)
- Measure CPU, RAM and throughput; publish the numbers
- ✅ GitHub Actions: `go test`, `go vet`, Windows build, automatic release per version with SHA-256

## ✅ 0.2 – Privacy Gateway MVP (released 2026-12-17)
- ✅ (alpha.1) **Multiple proxy endpoints**, each bound to its own profile (e.g. 3686 Maximum · 3687 Balanced · 3688 VPN-only), fully user-configurable, isolated, with per-endpoint statistics
- ✅ (alpha.1) Profiles: duplicate; per-profile rules, upstream, adapter, kill switch, fail-closed policy, log level; "direct connections allowed?" switch
- ✅ (alpha.2) **CLUCKDNS**: DoH resolver per endpoint with cache, fail-closed (no silent fallback to Windows DNS), DNS through the bound adapter, remote DNS via upstream, verified presets (Quad9, Cloudflare, AdGuard, Control D) + custom
- ✅ (alpha.3) **CLUCKFILTER v1**: blocklists (hosts / domain / adblock-domain), wildcard + subdomain matching, de-dup, per-profile selection, own rules override lists, manual update with validation, SHA-256, 3 versions + rollback
- ✅ (alpha.4) **CLUCKAUDIT v1**: local live tests and simulations, reporting *Verified* / *Assumed* / *Not protected* / *Failed*
- ✅ (alpha.4) Proxy loop protection (e.g. Proxifier redirecting CLUCKIFY into itself)
- Optional SOCKS5 username/password on the listener, SOCKS5 UDP ASSOCIATE
- Rule editing in place, rule search, wildcard app paths
- Optional "run at sign-in" (per-user Run key, opt-in)
- Code signing (e.g. SignPath Foundation for OSS)

> **Application protection plan (CLUCKROUTE · CLUCKGUARD · CLUCKBAN · CLUCKSHIELD, security profiles):** see [docs/APP_PROTECTION.md](docs/APP_PROTECTION.md) – features sorted into user-mode / WFP service / driver / browser / research.

## 0.2.x – Application protection in user mode
- ✅ 0.2.1: audit levels *simulated* and *unstable* (retries must not hide instability); Danish audit texts; profile templates NORMAL / STRICT (per-app port allowlists, no LAN access)
- ✅ 0.2.2: HARD DENY tier + emergency rules; **CLUCKBAN v1** (quarantine for repeated violations in proxied traffic; never triggered by ad/tracker list hits; manual release; reasons shown)
- ✅ 0.2.3: CLUCKBAN fix – browsers and Proxifier are warned, not quarantined (first Windows test)
- ✅ 0.2.4: self-test fix – a lost test answer is never counted as "refused"
- ✅ 0.2.5: **LEARNING** profile and "approve once / session / permanently" prompts; LOCKDOWN preset

## 0.3 – System-wide enforcement (opt-in, separate service) + DNS/filter extras
**Detailed plan: [docs/WFP_PLAN.md](docs/WFP_PLAN.md)** – minimal `cluckify-svc` on tailscale/wf (pinned, vendored), secured named pipe, recovery tool, CLUCKTREE, rollout in steps A–F (read-only → canary → one app → Strict → lock-to-proxy + anti-bypass → CLUCKTREE + system kill switch), each a separate prerelease with explicit approval. The portable proxy mode stays independent and unprivileged.
- **First, before any enforcement feature: recovery policies** ([details](docs/APP_PROTECTION.md#5a-recovery-policies--crash-and-reboot-behaviour-requirement-added-2026-12-17)). A crash of the CLUCKIFY service must never silently undermine fail-closed protection. Selectable **Safe Recovery** (temporary restrictions vanish with the service, always announced) and **Strict Lockdown** (protected apps stay blocked through crashes and reboots via persistent + boot-time WFP filters until protection is restored or the user explicitly unlocks). Includes a state journal, transactional rollback, the `cluckify-recover` emergency tool and CLUCKAUDIT crash/reboot/rollback verification. A protected app is never silently reverted to direct internet access.
- **Status (2026-12-18):** stage A ✅, B ✅, C ✅ (block a chosen program, Safe Recovery), D ✅ (Strict Lockdown for chosen programs, integrity check, notification categories) – all verified on Windows with ProtonVPN, Windows Firewall and ESET. **Stage E ✅ (verified 0.3.0-alpha.24, 2026-12-18): application proxy enforcement** – lock a program to one CLUCKIFY port (WFP: only TCP to that loopback port; proxy: refused on every other port; file identity checked) ([checklist](docs/WFP_STAGE_E_TEST.md)). Known limits: IPv6/LAN/QUIC not measured, redirect drivers (Proxifier) can bypass, WebView2 not per-app. Stage F (CLUCKTREE, system kill switch) next – starts only when asked.
- **Proxy enforcement (WFP, no driver – stage E):** lock an app to a CLUCKIFY endpoint (enforcement only – the app must be set to use the proxy; no fallback), block an app's direct internet or all internet, restore normal access, Safe Recovery or Strict Lockdown. *Not* automatic routing: transparent redirection of unconfigured apps is **CLUCKROUTE (0.4, driver)**.
- **CLUCKGUARD (WFP):** per-app port allowlists for all apps (TCP/UDP, IPv4/IPv6), inbound default-deny, QUIC/UDP blocking, direct-DNS (53/853) anti-bypass, LAN protection
- Recovery: dynamic WFP sessions, panic/restore button, auto-revert of lockdown changes
- DNS over TLS; opt-in scheduled blocklist updates; per-app blocklist exceptions; DNS benchmark
- Optional, clearly identified external diagnostics (public IP, DNS-leak, IPv6) – off by default
- `cluckify-svc` Windows service (the only elevated component), talking to the UI over a named pipe with an ACL
- WFP **filters** (no driver) using `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`: per-app allow/block, default-deny, and a real system-wide kill switch ("only the VPN adapter may reach the Internet")
- Dynamic WFP sessions (`FWPM_SESSION_FLAG_DYNAMIC`) so every filter disappears automatically if the service crashes; tested rollback
- Clear separation in the UI: *proxy-level* vs. *system-enforced* protection
- Connection prompts for unknown apps (allow once / always / block)

## After 0.3 – Blocklists that look after themselves (owner's test, 2026-12-23)
Found while using ten lists in daily browsing. Blocking itself worked; no leak was found. **Nothing here is built yet, and no code changes during the 0.3.0 test period.**
1. **Bug: updating an unchanged list uses up the rollback versions.** `store()` saves a new version even when the content is identical, so three clicks leave three equal copies. Compare SHA-256 first, keep the versions, and say "already the newest".
2. **"Update all".** "Update now" only updates the selected list, but reads as if it updates everything. One list stayed six days old because of this (830,714 → 878,946 domains).
3. **Optional scheduled updates** (already planned above as opt-in). Off by default; interval per list (6 h, 12 h, 24 h, 1 week; default 24 h). If the PC was off, wait a few minutes after start. Because nobody is watching: keep the old list and tell the user when the new one is empty, halved, suddenly doubled or cannot be fetched.
4. **Show age, not only a date.** "6 days old", yellow after a week. The time is currently cut off in the column.
5. **Understand `$all` and `$document` in adblock lists** as "the whole domain". Dandelion Sprout's Nordic filters give 18 domains today; 97 more, many of them fake parcel and streaming sites aimed at Danes, are skipped.
6. **Show both port and profile in the log,** and warn when a port and a profile share a name ("Default copy" was both).

## Before the big 0.5 layers – CLUCKIFY for beginners (owner, 2026-12-25)
"Right now it is not a program someone new to the internet can use on their own – there is a lot to know and learn." Settings in **tiers**, each with **guided setup built in**:

| Tier | Shows | Setup steps inside it |
|---|---|---|
| **Simpel** | Am I protected? What was blocked? Panic button | Start guide: browser? VPN (auto-detected)? How strict: Afslappet / Normal / Paranoid høne → sets everything up and runs a self-test (✅ or what is missing, in plain words) |
| **Normal** | + ports, profiles, block lists by name | "Encrypted DNS" step: pick from a list or **enter your own DoH address (with a "find one here" link and a test button)**; "**Choose a proxy port** → which programs should go through it?" (pick from running programs, with ready presets: browser, Discord, game launchers …) |
| **Avanceret** | + rules, CLUCKGUARD, LEARNING, logs | template steps (NORMAL/STRICT/LEARNING/LOCKDOWN) with what each one changes |
| **Ekspert** | everything, incl. the WFP service, Strict Lockdown, recovery | today's pages |

- Every technical word gets a one-sentence "Hvad betyder det?" in plain language (DA/EN).
- **Every choice shows a short pro / con with a small note** (owner), e.g. *Encrypted DNS (DoH)* – ✅ your internet provider cannot see which sites you look up · ⚠ a few networks (hotel, work) block it; if names stop working, that is why · 📝 pick a provider you trust, they see your lookups instead. *Kill switch* – ✅ nothing leaks if the VPN drops · ⚠ no internet at all until the VPN is back · 📝 recommended with a VPN. *STRICT template* – ✅ only web ports, no local network · ⚠ games, voice chat and mail clients may stop working · 📝 start with NORMAL if unsure.
- Status in everyday words: "Your browser is protected. Discord goes around – include it?" with a button.
- Risky choices explain briefly what you lose before they are applied.
- The tier only changes what is *shown*; protection works the same in every tier. Switching tier never changes settings.

## 0.3.2 – CLUCKMIRROR (look-alike domains) – in 0.3.2-rc.2
- The proxy already sees the name every connection goes to. CLUCKMIRROR compares it with the user's own list of
  important domains: look-alike characters (Cyrillic/Greek letters, rn→m, vv→w, 0→o, punycode decoded) are
  blocked; the protected name used elsewhere (mitid-dk.com, mitid.dk.x.net, mitid.com) or one letter off a long
  name (borgr.dk) is reported and allowed, or blocked with "block all". Approved names, own sister domains. Local
  only, no lists from others, no lookups. Owner's idea from the 2026-12-29 brainstorm.
- Later: a CLUCKAUDIT check for it; Danish explanations in the notice (today the reason text is English).

## 0.4 – Smarter visibility
- Domain attribution for non-proxied traffic via the DNS-Client ETW provider (no driver)
- Per-app traffic graphs; trusted-network profiles that switch automatically by Wi-Fi SSID/gateway
- Blocklist subscriptions (local files only; downloads only with explicit consent)

## 0.4 – CLUCKROUTE transparent routing (driver)
- Research and prototype: WinDivert (signed, LGPL-3.0) vs. own WFP connect-redirect callout driver; child processes, existing connections, UDP, IPv6, loop exclusion of CLUCKIFY itself
- "Route this program through endpoint X" from the network task manager – aims to replace Proxifier

## Priorities (decided 2026-12-17)
1. **0.3 – WFP application firewall and system-wide enforcement** (with the recovery policies) and **anti-bypass** (direct DNS/DoT, QUIC, IPv6, unproxied apps).
2. **0.4 – CLUCKROUTE**, aiming to replace Proxifier.
3. **Post-quantum TLS verification and crypto agility** for CLUCKDNS (audit handshake, Standard / Prefer / Require-PQ).
4. Research: **ODoH**, **ECH and browser integration (CLUCKCOMPANION)**, optional integration with existing traffic-analysis defences (Maybenot/DAITA via the VPN).
5. Experimental traffic obfuscation: separate, research-only, never mixed into production protection; the patented DNS method is on hold.

Core rule: **documented protection, measurable effectiveness, open standards, no telemetry, no false promises.**

## Research tracks (no code yet)
- **CLUCKOBSCURA** – traffic-analysis protection: [docs/TRAFFIC_PRIVACY.md](docs/TRAFFIC_PRIVACY.md). Website-fingerprinting defences that work (Tamaraw, Adaptive Tamaraw, ephemeral blocking) need a cooperating endpoint and cost roughly +100–250 % bandwidth; padding-only fails against adaptively trained attackers. The only client-side candidate (DNS obfuscation) is patented (US 12,375,501) and on hold. Only lab-measured results may ever be claimed.
- **CLUCKQUANTUM** – post-quantum crypto: [docs/POST_QUANTUM.md](docs/POST_QUANTUM.md). CLUCKDNS already *offers* X25519MLKEM768 (Go 1.24 default); next: audit handshake to *verify* resolver support, and Standard / Prefer / Require-PQ policies for DNS.

## Long-term
- **"The Coop" – BAWK app list (idea, owner 2026-12-18):** a sidebar page listing BAWK apps (from a pinned list in a BAWK repo – not a general downloader), each with install / update / remove and its CLUCKIFY port. Only on click (no background checks unless the user enables them), fetched through CLUCKIFY's own proxy, installed per user without admin. Each release carries a BAWK manifest (default port, network needs) shown **before** install; installing can create the port profile and, with the user's admin approval, the stage E lock; remove takes both away again. **Requires signed releases first** (SHA-256 next to the file proves integrity, not origin): verify a signature against a public key built into CLUCKIFY before anything is run.
  - **Green flag before push (owner):** a release enters the signed Coop list only after the owner has verified it on Windows and signed it – the signature *is* the green flag. Alphas/rcs stay on GitHub for testers (optional "test" channel the user must turn on); the default channel only ever offers green-flagged releases.
  - Status light per app, always colour **plus** symbol/text (colour-blind safe): ● green "OK" (installed, port running, lock verified by the self-test), ● blue "update" (newer release found at the last check – with the check date, since there are no background checks), ● orange "attention" (port stopped or lock missing), ● red "error" (signature failed, file missing or changed), ○ grey "not installed".
- **CLUCKCOMPANION** browser extension (Firefox + Chromium MV3): status, auto proxy config, tracking-parameter removal, WebRTC policy, diagnostics
- Browser policy templates (Firefox `policies.json`, Chromium/Edge policies) generated for the user to apply
- **Local system resolver (idea, owner 2026-12-18):** CLUCKDNS on 127.0.0.1:53 so programs that do not use the proxy get the same DoH + blocklists; opt-in, with auto-revert and an emergency restore of Windows' DNS settings, and a written decision on what happens to DNS when CLUCKIFY is not running (fail-closed vs. restore).
- DNS over QUIC / DoH3 if needed; VPN-provided DNS detection; telemetry block profiles from licensed lists

## Experimental research (no commitment)
- Anti-DPI techniques (legal + safety review first; never on by default)
- Fingerprinting and cookie isolation only via browser-native mechanisms; cosmetic filtering via established extensions

## 0.5+ – CLUCKBOX research
- **First step – disposable browser profiles (idea, owner 2026-12-18):** CLUCKIFY starts a browser with a fresh, empty profile folder (Firefox `-profile`, Chromium/Edge `--user-data-dir`), locks it to a CLUCKIFY port (stage E, `socks5h` so names never reach Windows' DNS cache), keeps downloads inside the profile with a "save out" step, and deletes the profile when the **last** process using it has exited; after a crash the leftover profile is deleted at the next start (journal). Removes cookies, cache, history, localStorage/IndexedDB and service workers. **Not** covered and to be stated: Windows' own traces (recent files, jump lists, thumbnails). No driver, no admin.
- Evaluate **AppContainer / LPAC** (no admin, Windows-native capability model) for isolated browser and app sessions
- Evaluate **Windows Sandbox** (`.wsb` configs) for disposable sessions on Pro/Enterprise
- Study Sandboxie Classic (GPLv3) design; do **not** build a custom security boundary without a written threat model and review
- Transparent redirection into CLUCKPROXY via a signed WFP callout driver or WinDivert, only after an external review

## Ideas from the owner's brainstorm (2026-12-19) – not planned, no code
Collected so they are not lost. Each needs a plan, failure cases and tests before any work, and none may weaken the standing rules (no telemetry, fail-closed, never touch third-party firewall/VPN/security rules, no drivers without explicit approval, never claim unverified protection).

- **One-click re-bind after an app update.** A locked app's exe changed (e.g. a new MANTRA version) → show old and new side by side (version, date, size, signer) and ask "Yes, this is my update – bind again". Still the user's decision; never automatic, so a replaced exe cannot inherit the lock. First candidate after 0.3.0.
- **Start via proxy (app profiles, no Proxifier, no driver).** A dropdown of profiles that create a shortcut with the app's own proxy flags, and switch on the WFP lock for that exe at the same time (the flag asks, the lock enforces). Chromium/Electron: `--proxy-server=socks5://127.0.0.1:PORT` + `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`; Discord through `Update.exe --processStart Discord.exe --process-start-args "…"`; Firefox via a separate profile `user.js` (proxy + remote DNS). Known limit: UDP (voice) cannot go through Chromium's SOCKS5 – with the lock it is blocked, not leaked; say so in the UI.
- **System proxy as the easy road**, WFP as the fence: cooperative apps follow the Windows proxy setting, everything else is held by the lock.
- **Per-app block lists** (e.g. telemetry hosts) with CLUCKIFY's own WFP filters.
- **ufw-style rules:** `cluckify allow|deny in|out … / status`. CLUCKIFY's own WFP sublayer: a block from any source wins, so CLUCKIFY can only make things **stricter, never looser** than Windows Firewall/ESET/ProtonVPN – and never edits their rules.
- **Outbound allow-list per program** (default deny out) with a learning week, then ask mode (allow always / once / block). Windows' own needs (DNS, time, updates, Defender, the VPN app) must be handled explicitly. Idea source: simplewall (GPLv3, WFP) – ideas only.
- **Watchdog (sshguard/fail2ban-like):** read Windows' failed-logon events (RDP, SMB) and ban an IP for a while with own WFP filters; plain-language log.
- **Night watch:** learn when the owner never logs in and require more in that window (known IPs only, harder limits); morning report "tonight: 3 SSH attempts, all blocked". Must never lock the owner out – recovery path always kept. Optional link to Hen Zen's sleep timer via the BAWK manifest.
- **Feather Brain:** tiny local statistics (per-app normal destinations, volume, time of day) that flag anomalies (e.g. a Blaster-like burst to hundreds of addresses on one port). **It suggests, it does not decide** (or blocks temporarily and says so). Optional local language model (e.g. Ollama) only to explain findings in plain words – never running constantly, never online.
- **`cluckify run cluckhead` – the whoops reset.** Recovery passphrase generated on the machine at install: 5–6 random chicken words from many languages, **a–z only, hyphen-separated** (typeable on any keyboard, also in an emergency), shown once in large type ("write me down / print me"), optional save to USB, only a hash stored; works only from the local console. No fixed or documented default password, ever.
- **CluckNS – standalone local DNS resolver** (owner's brief 2026-12-20): own BAWK app, reuses CLUCKDNS + CLUCKFILTER through a shared module, Unbound for the recursive mode, modes Autonomous / Encrypted Provider / Private Remote / LAN (off). Now its own repository: https://github.com/caffinatedchicken/CluckNS (plan in docs/PLAN.md there).
- All of it: Danish and English from the start; English is needed for everyone else.

## Not planned
Telemetry, accounts, cloud features, ads, subscriptions, TLS interception or root certificates (mandatory or optional), bundled third-party blocklists, automatic network activity the user did not enable.

- **CLUCKLINK** (owner brief 2026-12-22): a read-only, versioned local pipe in Cluckify.exe so other BAWK apps can discover endpoints (id, listen, protocols, adapter/kill switch/DNS state, stats – never credentials). Proposal in CluckingFiles' docs/CLUCKLINK.md. Not before 0.3.0 stable; needs the owner's go.
- **Faster start** (owner, rc week 2026-12-22: "no problems at all", only that the last thing loads very slowly). Likely the block lists: endpoints deliberately wait for them (fail-closed). Idea after 0.3.0: a compact pre-parsed cache of each list (checked against the list's hash), so parsing is skipped – the waiting rule stays.
- **BAWK Nest ("Reden")** (owner, 2026-12-22): one folder of passphrase-encrypted "eggs", one per BAWK app, for restoring everything after a dead PC. CLUCKIFY's egg (endpoints, profiles, rules, lists; upstream passwords re-sealed with the passphrase instead of DPAPI) would restore first. CLUCKIFY may also keep other apps' eggs it cannot open. Details: CluckingFiles docs/EGGVAULT_LINK.md. Not before 0.3.0 stable.
- **EggVault Link** (owner briefs 2026-12-22): optional Master EggVault with one unlock for linked BAWK apps, per-app/per-credential permission, and a CLUCKIFY network gate ("no verified protection, no linked credentials") using short leases. Research and design: docs/EGGVAULT_LINK.md. Separate from The Nest and The Hatchery. Not before 0.3.0 stable.
- **CLUCKTRUST** (owner brainstorm 2026-12-22): internal Zero Trust for BAWK – UAC pairing of apps to endpoint ids with the SYSTEM service as authority, BAWK Trust Root (offline root key, Ed25519-signed release manifests, no silent downgrade), CLUCKTEST "prove it" per pairing (new cases in CLUCKAUDIT + canary), CLUCKDOWN emergency lockdown, a trust log for pairing/lease/credential decisions, recovery that resets pairings but never opens vaults. Stages and threat model: docs/CLUCKTRUST.md. After 0.3.0 stable.
- **BAWK Trust Root + Release Forge** (owner 2026-12-22): root key and release key (minisign/Ed25519), keys never in GitHub/CI/AI folders, CI builds unsigned candidates, Release Forge (key-ceremony wizard with tested recovery, small separate signer, review screen, Recovery Center, dashboard, independent builds in Windows Sandbox), rollback protection, recovery playbook. Design: docs/TRUST_ROOT.md. No keys generated yet.
- **CLUCKGUARD for every program** (owner brief 2026-12-25): monitor-only → fingerprints → notify-on-blocked-first-attempt (true "ask" needs a kernel callout, so not that) → per-app OS-level enforcement → proxy/VPN-only → CLUCKPANIC emergency lockdown. Plan with limits: docs/CLUCKGUARD_PLAN.md. After 0.3.0.
- **CLUCKAUDIT "who is listening"** (owner, 2026-12-25): a check that lists programs listening for incoming connections right now (TCP/UDP, IPv4/IPv6), and whether each is only local or reachable from the network – reported, not changed. Pairs with CLUCKGUARD's inbound default-deny.

## Idea: CLUCKBAN Inbound – the doorman (owner idea, 2026-12-26)
ufw + fail2ban/sshguard for Windows, inside CLUCKIFY's own WFP sublayer. Not before 0.3.1 and the beginner tiers.
- **Open doors page:** which programs listen on which ports, and whether Windows Firewall lets the LAN or the internet reach them (builds on "who is listening").
- **Watch the open doors:** failed logons from Windows' Security log (event 4625: RDP, file sharing) and the OpenSSH server log.
- **Door-knocker detection (sshguard-style, network level):** N dropped inbound attempts from one IP within X seconds (e.g. 5 in 10 s, any ports) = a scan. Source: WFP drop events (read-only subscription by the service), Windows Firewall log as fallback. The ban then also covers the ports that ARE open – that is the gain; closed ports dropped it anyway.
- **Time-limited bans:** after N failures from one remote IP, the service blocks that IP for 10 minutes (configurable) with its own filter. Never touches Windows Firewall or other software's rules.
- **Lesson from the owner's servers:** a permanent fail2ban list grew for years until it ate the server's memory. So bans always expire, repeat offenders get *longer* bans (escalation) instead of permanent ones, and the ban list is one compact set/filter group, never one rule per IP growing forever.
- **Safety from day one:** own addresses are never banned; LAN addresses are **warned, not banned** by default (a router or printer must never be locked out – but a LAN device scanning this PC is front-page news, e.g. a compromised camera or TV); every ban expires, visible and removable with one click, emergency recovery clears them, no ban is ever hard.
- **The LAN is not always "mine":** on a shared network (building/ISP network, large subnet – the owner's own PC sits on a /21) the neighbours are strangers. The user chooses per network: *own devices* (warn only) or *strangers* (ban like the internet).
- **Honest scope:** on a home PC behind NAT this only matters for doors the user opened (RDP, SSH server, game server, port forwarding). The Morning Cluck reports the bans.

## Idea: ports per program (owner, 2026-12-26) – planned for 0.4
Least privilege for locked programs: each lock carries its own allowed destination ports
("Firefox: only 80, 443"; "CluckingFiles: 22, 443"), enforced by the proxy for that program, instead of one
port list per profile. Anything else is refused (and, for non-browsers, counts towards CLUCKBAN).
Honest limit to state in the UI: malware that calls home on 443 is not stopped by a port rule – block
lists, The Morning Cluck (new addresses) and CLUCKGUARD (new programs) are the other layers.

## Idea: click proxy (owner, 2026-12-26) – planned for 0.4
Right-click a program in Explorer: **"Start through CLUCKIFY"** (soft – for Electron/Chromium apps via
`--proxy-server=`, nothing installed) and **"Lock to CLUCKIFY…"** (hard – opens the lock dialog filled in).
Context-menu entry per user (HKCU), off by default, removable with one click; on Windows 11 it sits under
"Show more options" unless a packaged menu is added later. Test case: Discord. Honest limits to show in the UI:
Discord voice uses UDP, which CLUCKIFY's proxy cannot carry yet (no SOCKS5 UDP ASSOCIATE) – text goes through
the proxy, voice does not, and a lock would stop voice. Discord moves to a new `app-x.y.z` folder on every
update, so a path lock must notice the new version and ask before locking it again.

## Idea: CLUCKSILENCE – the silent chicken (owner brief, 2026-12-26)
A philosophy and future profile: no unnecessary signals, answers or exposure – proven, never claimed. See
[docs/CLUCKSILENCE.md](docs/CLUCKSILENCE.md) with a table of what already exists. After 0.3.x is stable.

