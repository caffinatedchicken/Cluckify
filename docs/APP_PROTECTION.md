# CLUCKIFY – Advanced Application & Network Protection (plan)

_Status: planning document · added 2026-12-17 (after 0.2.0) · nothing here is implemented yet_

Guiding principle from the brief: **Only necessary connections. Only necessary ports. No unauthorized traffic. No silent bypass.**

Modules: **CLUCKROUTE** (per-app routing), **CLUCKGUARD** (adaptive app firewall), **CLUCKBAN** (Fail2Ban-inspired quarantine), **CLUCKSHIELD** (attack-surface reduction), **Security profiles** (NORMAL / STRICT / LEARNING / LOCKDOWN / NO EYES), all verified by **CLUCKAUDIT**.

---

## 1. Technical ground truth (researched 2026-12-17)

| Question | Finding | Consequence |
|---|---|---|
| Can a user-mode service block/permit per application? | Yes. WFP filters at `ALE_AUTH_CONNECT` (outbound) and `ALE_AUTH_RECV_ACCEPT` (inbound) can match the application ID; they are added with `FwpmFilterAdd0` from user mode (administrator rights). | "Block direct internet", "only these ports", "block inbound", "lock app to proxy" need **no driver** – only a privileged service. |
| Automatic rollback if the service crashes? | Objects added in a **dynamic WFP session are deleted automatically when the session ends**; persistent filters cannot be added from a dynamic session. | Default to dynamic sessions: a crash can never leave the PC locked out. Permanent rules are re-applied by the service at start. |
| Will return traffic of allowed connections be blocked? | No. ALE filtering is **stateful**: once a connection is authorised, an ALE flow is created and its packets pass. | Rules are written for *destination* ports; dynamic local source ports and replies need no rules (requirement in the brief). |
| Can WFP transparently *redirect* an app into CLUCKPROXY? | Only with a **kernel callout driver** at the `ALE_CONNECT_REDIRECT` layers. Redirected UDP has known pitfalls. | True "route this .exe through port 3686" (Proxifier replacement) needs a driver – either an own signed WFP callout driver or the existing signed **WinDivert** (LGPL-3.0/GPL-2.0, GPL-compatible). |
| Threat intelligence | CISA KEV is published as JSON/CSV with a license page; HaGeZi TIF already integrated. | KEV lists *vulnerable products*, not network indicators – useful for "your installed X is in KEV, update it", **not** for blocking ports. License to be checked before use. |

## 2. Feature categorisation (as requested)

### A. Possible in the existing user-mode proxy (no admin) – for traffic that uses an endpoint
| Feature | Module |
|---|---|
| Per-app **destination port allowlist** + default-deny for other ports (e.g. browser: 80/443 only) | CLUCKGUARD |
| Rules combining app + destination + port (+ endpoint/adapter via profile) – partly exists today; add a rule editor for combined conditions | CLUCKGUARD |
| A permitted website does **not** gain other ports (rules match host *and* port) | CLUCKGUARD |
| Block access to **local network ranges** (RFC 1918, link-local, ULA) per profile | CLUCKGUARD |
| **HARD DENY** rules: a priority tier evaluated before everything else, cannot be overridden by allow rules or lists | CLUCKSHIELD |
| **Emergency rules**: one switch that blocks a domain/IP/port for all endpoints immediately | CLUCKSHIELD |
| **CLUCKBAN quarantine**: temporary isolation of an app or destination after repeated violations (forbidden ports, invalid proxy requests, loops, connection floods, repeated bypass attempts); configurable thresholds/durations; whitelist; manual release; plain-language reason. Ad/tracker list hits **never** count. Purely defensive. | CLUCKBAN |
| Profiles **NORMAL / STRICT / LOCKDOWN** as presets; **LEARNING**: observe, propose rules, user approves once / session / permanently | Profiles |
| **Approve unknown connection** once / for the session / permanently (prompt via tray notification) | Profiles |
| Network-oriented task manager: per-process connections and traffic for proxied apps (exists), all apps read-only (exists) | CLUCKROUTE (view) |

### B. Requires WFP + a privileged service (`cluckify-svc`, admin, no driver)
| Feature | Module |
|---|---|
| **Block an app's direct internet** / allow it only to a CLUCKIFY endpoint ("lock app to proxy") – works for apps with proxy settings; others simply lose direct access (fail-closed) | CLUCKROUTE |
| **Block an app completely**; restore normal access | CLUCKROUTE |
| Per-app destination-port allowlists for **all** apps, TCP and UDP, IPv4/IPv6 separately | CLUCKGUARD |
| **Block unsolicited inbound** (default-deny inbound with per-app exceptions); close unused listening services | CLUCKGUARD |
| **Block QUIC/UDP** per app (forces browsers back to TCP/443, which the proxy can see) | CLUCKGUARD |
| **Block direct DNS** (UDP/TCP 53, DoT 853) for apps, so DNS cannot bypass CLUCKIFY | CLUCKGUARD |
| **Force an app onto a VPN adapter** (permit only via that interface, block others) and a **system-wide kill switch** | CLUCKROUTE |
| CLUCKBAN quarantine for **all** apps (isolate from the internet at OS level) | CLUCKBAN |
| Session-only vs permanent rules; automatic cleanup via dynamic sessions | all |

### C. Requires driver integration
| Feature | Notes |
|---|---|
| **Transparent per-app routing** into an endpoint (true Proxifier replacement), incl. apps without proxy support | WFP connect-redirect callout driver (needs code signing + Microsoft attestation) **or** WinDivert (already signed). Must handle child processes, existing connections (only new flows are redirected), loop prevention (CLUCKIFY's own process always excluded), IPv6, UDP limits |
| Deep protocol-pattern detection on raw packets | Only if a clear, documented benefit exists |

### D. Requires browser integration (CLUCKCOMPANION)
| Feature | Notes |
|---|---|
| WebRTC leak control, tracking-parameter removal, per-site status | Browser APIs/policies only |
| Telling the user which tab caused a blocked request | Extension ↔ CLUCKIFY local channel |
| Browser-side exploit mitigations | Leave to the browser (site isolation, updates); CLUCKIFY only reports outdated browsers |

### E. Requires further research
| Topic | Question |
|---|---|
| CISA KEV / CVE / advisories | Map installed software versions to KEV entries locally (no upload); which sources are reliable and how licensed; never auto-block a port just because a CVE exists |
| "Virtual patching" | Realistic only for plaintext protocols or at the WFP level for whole ports/services; HTTPS content is opaque (no TLS interception) |
| Protocol fingerprinting | Detect e.g. non-TLS data on port 443 through the proxy (first bytes after CONNECT) – cheap heuristic, false-positive risk |
| Child processes | Inherit app rules for spawned helpers (browser sandboxes, updaters) – ETW process events vs. WFP app IDs |
| Zero-days | Out of scope for detection; only attack-surface reduction (fewer ports/protocols) is honest |

## 3. Security profiles (presets, all editable)

| Profile | Contents | Layer |
|---|---|---|
| **NORMAL** | Blocklists, own rules, direct allowed | proxy |
| **STRICT** | + port allowlist (80/443 for browsers), no LAN access, QUIC blocked (with service) | proxy (+WFP) |
| **LEARNING** | Logs every new app/host/port combination and proposes rules; never auto-approves permanently | proxy |
| **LOCKDOWN** | Default-deny; only explicitly approved connections; unknown → prompt | proxy (+WFP) |
| **NO EYES** | DoH (fail-closed), VPN-bound adapter, kill switch, no direct internet, anti-bypass (direct DNS/QUIC blocked with service), blocklists incl. TIF, logging "blocked only" or off | proxy + WFP |

## 4. CLUCKAUDIT additions

New result levels as requested: **verified · simulated · assumed · unstable · not protected · failed**.
- *simulated* = proven by an in-memory simulation (today shown as verified – will be relabelled).
- *unstable* = passed only after retries. ✅ Done in 0.2.1 (0.2.0 reported "verified (passed on attempt N)").

New checks per feature: application routing, port blocks, HARD DENY priority, quarantine + automatic release, IPv4/IPv6 bypass, DNS leaks (direct port 53/853 attempts), VPN drop (system-wide, with service), unauthorised direct connections, inbound connections, proxy loops, rule isolation between profiles, safe recovery after a crash (service killed → dynamic filters gone → verified).

## 5. Safety rules for the privileged parts
1. Filter lifetime follows the **recovery policy** (section 5a) – never "dynamic by default" for protected applications.
2. A **"panic / restore networking"** button and a separate emergency recovery tool (section 5a).
3. CLUCKIFY's own process, DNS resolver and update/blocklist downloads are always permitted explicitly (no self-lockout, no loops).
4. *Enabling* a system-wide lockdown requires confirmation and auto-reverts after 60 s unless confirmed (like display-resolution changes). This applies only to the moment of change, never to a crash.
5. The UI stays unprivileged; the service exposes a minimal, ACL-protected named-pipe API.

## 5a. Recovery policies – crash and reboot behaviour (requirement added 2026-12-17)

**Requirement:** dynamic WFP sessions must not silently undermine fail-closed protection when the CLUCKIFY service crashes. **A protected application is never silently reverted to direct internet access.**

### Research findings
| Mechanism | Behaviour (Microsoft documentation) | Use |
|---|---|---|
| Dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`) | All objects added in the session are deleted when the session ends – including when the service process crashes. | Only for *temporary* restrictions, and for protected apps only under Safe Recovery. |
| Persistent filter (`FWPM_FILTER_FLAG_PERSISTENT`) | Survives a stop/start of the Base Filtering Engine (BFE) and lives until deleted; it is independent of the CLUCKIFY process. Cannot be created from a dynamic session. | Strict Lockdown: survives a service crash and a reboot. |
| Boot-time filter (`FWPM_FILTER_FLAG_BOOTTIME`) | Enforced from when tcpip.sys starts, before BFE runs; disabled when BFE starts and persistent filters take over. The hand-over is atomic, so a provider with both never has a gap. Cannot be combined with the persistent flag on one filter. | Strict Lockdown: closes the window during boot before BFE has loaded persistent filters. |
| Provider with a Windows service name | Tested 2026-12-17: disabling the linked service immediately disables the provider and its persistent filters; the flag survives re-enabling and reboot. | **Not used** (alpha.7): Strict Lockdown must not be switched off by a service start-type change. |
| Security auditing | Windows logs events when boot-time/persistent filters are added and when run-time filters are added/removed. | Independent evidence for CLUCKAUDIT and incident review. |

All CLUCKIFY objects are created under **one CLUCKIFY provider GUID and one sub-layer**, so they can be enumerated, compared and removed exactly, without touching other software's filters.

### Two selectable policies (per protected application or profile)

| | **Safe Recovery** | **Strict Lockdown** |
|---|---|---|
| Filter lifetime | Dynamic session | Persistent + boot-time filters |
| Service crash | Restrictions disappear | App stays blocked (fail-closed) |
| Reboot | Restrictions gone until the service starts | Blocked from early boot until protection is restored |
| Leaves the PC usable if CLUCKIFY breaks | Yes | Yes for everything *not* protected; protected apps stay blocked |
| Unlock | Automatic (but never silent – see below) | Service restores protection, **or** the user explicitly unlocks in the UI or with the emergency tool |
| Intended for | Session rules, LEARNING approvals, temporary quarantine, testing new rules | Apps marked "protected" (locked to proxy, VPN-only, NO EYES), system kill switch |
| Default | For temporary restrictions | **For protected applications** |

**"Never silent" under Safe Recovery:** choosing Safe Recovery for a protected app needs an explicit confirmation that names the consequence. If the restrictions disappear because the service failed, CLUCKIFY must make it visible: a watchdog in the UI/tray notifies as soon as the service is gone; on the next start an unclean-shutdown marker produces a prominent warning ("app X had direct internet from 14:02 to 14:09"); the event is logged; CLUCKAUDIT reports it as *not protected* until acknowledged.

**Strict Lockdown safety:** only applications the user listed are locked – never the whole PC unless the user explicitly enabled the system kill switch. CLUCKIFY's own executables and the emergency tool are always permitted. The UI shows "protected apps are blocked – protection not active" with two buttons: *Restore protection* and *Unlock* (unlock asks for confirmation and is logged).

### Persistent enforcement and safe rollback
- Every change is made in a WFP transaction: either the whole new rule set is active, or the old one stays. A failed add is never reported as success.
- An on-disk **state journal** (expected filter set + hash) lets the service compare what *should* be active with what *is* active after a crash or reboot, and repair it.
- Rollback restores the previous journal state; removing protection for an app is an explicit user action, never a side effect of an error.

### Emergency recovery
- `cluckify-recover.exe` – a small separate tool (admin) that lists, and after confirmation removes, **only** objects of the CLUCKIFY provider. Works when the service and UI cannot start. Dry-run mode shows what would be removed. Every use is logged.
- Documented manual steps (incl. Windows Safe Mode) – to be written and tested before 0.3 ships.

### CLUCKAUDIT checks for this part
| Check | Method | Level |
|---|---|---|
| Policy matches enforcement | Enumerate the CLUCKIFY provider's filters: persistent/boot-time for Strict apps, dynamic for Safe apps | verified |
| Expected filters present | Compare live filters with the state journal | verified / failed |
| Crash behaviour | A disposable test service instance applies a canary rule (non-existent test executable) under each policy and is killed; Safe → rule must be gone, Strict → rule must remain | verified |
| Reboot behaviour | After every boot the service records whether Strict filters were present before it started (boot-time hand-over) | verified (with time of last boot) / failed |
| Rollback | Apply + roll back a canary rule set; nothing may remain | verified |
| Emergency recovery | Dry run of the recovery tool against the canary set | verified |
| Silent reversion | Unclean-shutdown markers and unacknowledged Safe Recovery reversions | not protected until acknowledged |
| Repeated attempts | A filter operation that needed retries | unstable – never hidden by retries |

## 6. Proposed order (planning first, one module at a time)
1. ✅ **0.2.1** – audit levels *simulated* / *unstable*; Danish audit texts; profile templates NORMAL/STRICT (port allowlist, no-LAN) in user mode.
2. ✅ **0.2.2** – HARD DENY tier + emergency rules; CLUCKBAN v1 for proxied traffic (quarantine, thresholds, release, reasons).
3. ✅ **0.2.5** – LEARNING mode + "approve once / session / permanent" prompts.
4. **0.3** – `cluckify-svc` + WFP with the recovery policies of section 5a (Safe Recovery / Strict Lockdown, journal, emergency tool, crash/reboot audit) **before** any enforcement feature ships; then lock app to proxy, block app, port allowlists for all apps, inbound default-deny, QUIC/DNS anti-bypass, VPN-only per app, system-wide kill switch, recovery tools.
5. **0.4** – research + prototype of transparent routing (WinDivert vs. own driver), then CLUCKROUTE "route this .exe through port X".
6. **Later** – CLUCKSHIELD research items, CLUCKCOMPANION.
