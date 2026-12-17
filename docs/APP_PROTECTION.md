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
- *unstable* = passed only after retries. **Change needed:** 0.2.0 reports "verified (passed on attempt 3)"; per the brief, retries must not hide instability → report *unstable* instead.

New checks per feature: application routing, port blocks, HARD DENY priority, quarantine + automatic release, IPv4/IPv6 bypass, DNS leaks (direct port 53/853 attempts), VPN drop (system-wide, with service), unauthorised direct connections, inbound connections, proxy loops, rule isolation between profiles, safe recovery after a crash (service killed → dynamic filters gone → verified).

## 5. Safety rules for the privileged parts
1. Dynamic WFP sessions by default; a watchdog restores normal networking if the UI and service disagree.
2. A **"panic / restore networking"** button and a command-line recovery (`cluckify-svc --remove-all-filters`).
3. CLUCKIFY's own process, DNS resolver and update/blocklist downloads are always permitted explicitly (no self-lockout, no loops).
4. Lockdown changes require confirmation and auto-revert after 60 s unless confirmed (like display-resolution changes).
5. The UI stays unprivileged; the service exposes a minimal, ACL-protected named-pipe API.

## 6. Proposed order (planning first, one module at a time)
1. **0.2.1** – audit levels *simulated* / *unstable*; Danish audit texts; profile templates NORMAL/STRICT (port allowlist, no-LAN) in user mode.
2. **0.2.2** – HARD DENY tier + emergency rules; CLUCKBAN v1 for proxied traffic (quarantine, thresholds, release, reasons).
3. **0.2.3** – LEARNING mode + "approve once / session / permanent" prompts.
4. **0.3** – `cluckify-svc` + WFP: lock app to proxy, block app, port allowlists for all apps, inbound default-deny, QUIC/DNS anti-bypass, VPN-only per app, system-wide kill switch, recovery tools.
5. **0.4** – research + prototype of transparent routing (WinDivert vs. own driver), then CLUCKROUTE "route this .exe through port X".
6. **Later** – CLUCKSHIELD research items, CLUCKCOMPANION.
