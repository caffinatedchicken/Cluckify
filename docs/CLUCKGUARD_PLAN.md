# CLUCKGUARD – application network protection (plan for after 0.3.0)

Status: **plan only – no code.** Owner brief 2026-12-25 ("CLUCKGUARD:
Application Network Protection"): *applications should only have access to
the network resources they actually need. Nothing more.* Builds on
docs/APP_PROTECTION.md (2026-12-17), which already sorted the features into
user mode / WFP service / driver. **CLUCKGUARD complements antivirus
software; it does not replace it.**

## 1. What exists already (verified, code read 2026-12-25)

| Brief | Existing piece | Scope today |
|---|---|---|
| Per-app rules, ports, LAN block | CLUCKGUARD v1 (0.2.1): allowed ports + no-LAN + DNS-rebinding per profile | **proxied traffic only** |
| Ask / allow once / session / permanent | LEARNING mode (0.2.5, `internal/learn`) | proxied traffic |
| Repeated-violation quarantine | CLUCKBAN (0.2.2) | proxied traffic |
| Emergency block | HARD DENY + "Block everywhere" (0.2.2) | proxied traffic |
| Block an app / lock it to an endpoint | `cluckify-svc` WFP (0.3): program block, app-bind, canary, identity-changed detection | **system-wide, OS level** |
| Fingerprint changes | canary `IdentityChanged`, SHA-256 in pairing plans | partial |
| Monitor | CLUCKMONITOR (proxied) + Systemmonitor (all connections, from Windows' tables) | all connections, no bytes for direct ones |
| Bypass warning | CLUCKAUDIT "programs around the proxy" (31–36 seen 2026-12-23) | report only |

So the brief is mostly **"take what works for proxied traffic and enforce it
for every program at OS level"** – the WFP service is the place.

## 2. Hard technical limits (no own kernel driver)

1. **No true "Ask" for direct connections.** A user-mode WFP filter cannot
   hold a connection while a dialog waits; only a kernel callout can pend
   it. Honest design: **default-deny + notify on the blocked attempt** (WFP
   net events, `FwpmNetEventSubscribe`), the user allows, the program
   retries. The prompt says "was blocked – allow from now on?", never
   "waiting for you".
2. **WFP arbitration: a block wins.** CLUCKIFY's blocks hold even with ESET's
   firewall (also WFP); CLUCKIFY's *permits* cannot open what ESET blocks –
   good. Windows Firewall rules are ignored when another firewall is in
   charge – CLUCKGUARD uses its own WFP filters, never Windows Firewall rules.
3. **Redirecting drivers go first.** Measured with Proxifier; AdGuard and
   others are detected. While one runs, "direct blocked" is *not verified*.
4. **DNS lookups come from the DNS Client service**, not the app – per-app
   DNS-leak blocking means blocking the app's *own* port 53/853 traffic and
   requiring remote DNS via the proxy; host-name leaks through the shared
   service can only be reduced system-wide (CluckNS / DoH), and are said.
5. **Bytes per direct connection** need TCP extended statistics (admin, TCP
   only, per connection opt-in) – UDP shows counts, not bytes.
6. **Malware that rides allowed programs** (PowerShell, a browser, an
   injected process) uses their permissions. Mitigation: no blanket
   "always allow" for script hosts and LOLBins (powershell, curl, mshta,
   rundll32, regsvr32, certutil, bitsadmin, wscript, cscript) – they get
   their own strict template and are flagged in prompts.

## 3. Architecture

- **Enforcement in `cluckify-svc`** (SYSTEM, admin-only folder), own WFP
  provider and sublayer, dynamic session for "once/temporary", persistent
  filters for "always" – as the existing app-bind.
- **UI in Cluckify.exe** only asks the service through its pipe (writes need
  admin/UAC as today). The UI never holds WFP handles.
- Rule order unchanged: HARD DENY → CLUCKPANIC → quarantine → user rules →
  lists → profile default.

## 4. Modes

- **Monitor-only** (default when enabling): no blocking, shows which
  programs connect where, proxied/direct/VPN, first-seen destinations.
- **Ask-after-block** (outbound default-deny for *new* programs): known and
  allowed programs keep working; a new program's first attempt is blocked
  and a notification offers: Allow once · Allow 1 hour · Always allow ·
  Block · Always block · Investigate (opens its details: path, SHA-256,
  signature/publisher, destination, proxied or direct, VPN or direct adapter).
  Throttled: one notification per program per minute, duplicates merged.
- **Strict**: outbound default-deny for all programs not explicitly allowed.
  Windows itself keeps a reviewed built-in allow set (DHCP, DNS client,
  Windows Update, time) so the PC never locks itself out.

## 5. Fingerprints

SHA-256 + Authenticode (`WinVerifyTrust`) + publisher + path. A change
triggers **review**, never a "malware" label: "Discord changed (same
publisher, new signature date) – allow?" vs "unsigned file replaced a signed
one – blocked until you decide". Trusted-publisher rules optional. Pairs with
the BAWK Trust Root for BAWK's own apps.

## 6. CLUCKPANIC – emergency network lockdown

- One button (tray + window + optional global hotkey) → the service adds a
  top-weight **block-all** filter set (inbound and outbound, IPv4/IPv6) in
  its own sublayer, except loopback and an explicit, reviewed whitelist.
- Existing connections: new packets of established flows are dropped by the
  block filters at the transport layers where applicable; what cannot be
  cut is said, not claimed.
- Stays until manually released (persistent filters survive a restart,
  matching the existing recovery policies); `cluckify-recover.exe` can
  always remove it locally.
- Writes a local incident snapshot (last minutes of Systemmonitor and
  CLUCKMONITOR data) – no upload.
- Not dependent on the proxy. With CLUCKTRUST later, one panic can also
  trigger CLUCKDOWN (vault lock, leases revoked).

## 7. Privacy

All local; no telemetry; retention setting; one-click purge; optional
encrypted logs (age, passphrase); never uploads executables anywhere.

## 8. Stages

1. Monitor-only for all programs (Systemmonitor + net events), first-seen
   destinations, proxied/direct/VPN labels.
2. Fingerprints (SHA-256, signature, publisher, path changes).
3. Notifications on blocked first attempts (throttling, investigate view), incl. the exfiltration-channel watch (section 9).
4. Enforcement: per-app allow/block/ports, inbound default-deny, QUIC and
   direct-DNS blocks, script-host template.
5. Proxy-only / VPN-only per app (existing app-bind + adapter filters).
6. CLUCKPANIC.
7. Compatibility matrix on the owner's PC (ESET, Malwarebytes, Proxifier,
   ProtonVPN, AdGuard), recovery tests, hardening.

Each stage: CLUCKAUDIT checks (verified / simulated / unstable / assumed),
recovery tested, Windows evidence recorded separately from simulations.

## 9. A real case as a test scenario (r/antivirus "Absolutely terrified", Dec 2026)

What happened (as told by the victim): a "friend" who borrowed the PC ran
files from Telegram. Result: a RAT (message boxes "i'm in your pc lol",
reacting to what the user did), an infostealer (Steam, Discord, Instagram,
YouTube, itch.io accounts taken – the "Mr. Beast" Discord scam), probably a
miner (lag, overheating), scam texts to the phone. Malwarebytes and Defender
found nothing; pulling the network cable stopped the messages at once; a
first reinstall did not end it, a thorough wipe did.

Where CLUCKGUARD would and would not have helped:

| Step | CLUCKGUARD | Honest limit |
|---|---|---|
| Files from Telegram are run | – (antivirus, SmartScreen, a separate standard-user account for guests) | cannot stop a program from starting |
| Stealer sends cookies/tokens out | **Strict / ask-after-block:** a new, unsigned program's first connection is blocked and shown. New rule idea: **exfiltration-channel watch** – any program other than the approved Telegram/Discord apps talking to the Telegram bot API, Discord webhooks, paste or anonymous file-share sites gets a red warning, not a normal prompt | a stealer injected into the browser or run through PowerShell uses their permissions → LOLBin template, browser allowed only via the proxy |
| RAT keeps a control connection | Monitor shows an unknown program with a long-lived connection; **CLUCKPANIC is the "pull the cable" button** the commenters recommended | – |
| Miner | mining-pool blocklists, stratum ports flagged, "new program with constant traffic" | CPU use is not CLUCKGUARD's job |
| Accounts already stolen | – | stolen session tokens skip passwords and 2FA; only blocking the exfiltration in time helps |

Test scenario for stage 7: a harmless test program (own build) that tries
the Telegram bot API, a Discord webhook URL and a paste site – expected:
blocked and flagged under Strict; CLUCKPANIC cuts an open connection.
