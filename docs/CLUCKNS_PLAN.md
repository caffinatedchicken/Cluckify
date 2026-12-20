# CluckNS – Your DNS. Your Rules. (research and architecture proposal)

Status: **research and plan only – no code.** Source: owner's brief "CluckNS – Your DNS. Your Rules." (2026-12-20). A standalone BAWK app (GPLv3, Windows 10/11) that can integrate with CLUCKIFY but never needs it. Proposed home: its own repository `caffinatedchicken/CluckNS` once the plan is approved; these documents can move there.

Labels used below: **[verified]** checked in a source or test, **[assumption]** expected but not tested, **[to test]** needs a Windows test, **[unsupported]** not planned.

## 1. What already exists in CLUCKIFY (reuse, do not duplicate)
- **CLUCKDNS** (`internal/dns`): DNS codec, DoH/DoT clients, cache, verified presets (Quad9, Cloudflare, AdGuard, Control D), bootstrap IPs, fail-closed; its HTTP client uses the profile's dialer. **[verified in repo docs]**
- **CLUCKFILTER** (`internal/filter`): list parsing (HaGeZi, StevenBlack, own URL/file), reversed-label suffix map (subdomain matching), own rules override lists, downloads only on click, SHA-256 + 3 versions with rollback. **[verified in repo docs]**
- CLUCKAUDIT (plain-language log), WFP writer (for leak-blocking rules), i18n DA/EN, notify.

→ Extract `dns` and `filter` into a shared Go module (`bawk/dnscore`) used by both apps, so a fix lands in both. CluckNS adds: a listening server, modes, the recursive engine, Windows DNS switching, dashboard.

## 2. Engines – "Unbound or our own?"
| Option | For | Against | Verdict |
|---|---|---|---|
| **Unbound** (NLnet Labs) | Validating, recursive, caching resolver; BSD-3-Clause (GPLv3-compatible); official 64-bit Windows builds; DNSSEC, QNAME minimisation, DNS-over-TLS forwarding, serve-expired, RPZ filtering | C program – runs as a supervised child process (or libunbound via cgo, which complicates the Go build) | **Use for Autonomous mode** |
| Own recursion in Go (miekg/dns v2, BSD-3) | One language, small | Recursion + DNSSEC validation is exactly the "unnecessary custom DNS infrastructure" the brief forbids; years of hardening missing | **No** |
| AdguardTeam/dnsproxy (Apache-2.0) | All encrypted upstream protocols | Overlaps CLUCKDNS; large | Ideas only |
| 0xERR0R/blocky (Apache-2.0) | Mature Go blocker (CNAME inspection, lists) | Overlaps CLUCKFILTER | Ideas only |

## 3. Architecture
```
apps → Windows DNS client → CluckNS front (Go) 127.0.0.1:53 / [::1]:53  (loopback only by default)
          front: CLUCKFILTER (request name + every CNAME in the answer → CNAME cloaking) · rebinding guard
                 (no private/loopback IPs in public answers) · in-memory stats · fail-closed
          ├─ Autonomous      → Unbound child on 127.0.0.1:<private port> → root/TLD/authoritative
          ├─ Encrypted Prov. → CLUCKDNS (DoH/DoT; DoQ investigated) → provider, optionally via a CLUCKIFY proxy port
          ├─ Private Remote  → CLUCKDNS (DoT/DoH) → the user's own server (e.g. Unbound on the owner's Kimsufi box)
          └─ Local Network   → off by default; listens on a LAN address only after explicit approval + allow-list of devices
```
Each mode has its own settings and filter policy. Switching mode never opens a gap: the new engine must answer a health query before the old one stops.

## 4. Privacy – say exactly what each mode protects
| | DNSSEC validation | Encrypted transport | Who sees your names |
|---|---|---|---|
| Autonomous | yes (Unbound) | **no** – recursion to authoritative servers is plain UDP/TCP | your ISP and every authoritative server (minimised by QNAME minimisation) – unless bound to a VPN |
| Autonomous + VPN binding | yes | to the VPN exit only | the VPN provider + authoritative servers |
| Encrypted Provider | provider's (AD bit) or local later | yes (DoH/DoT) | the provider |
| Private Remote | your server's | yes | your server's ISP/recursion |
DNSSEC = the answer is authentic. Encryption = nobody on the way can read it. VPN = your IP is hidden. Three different things; the dashboard shows them separately. No EDNS Client Subnet by default (CLUCKDNS strips it; Unbound default sends none). **[to test]**

## 5. Network security and Windows
- **VPN binding / kill switch (Autonomous):** Unbound `outgoing-interface` = the VPN adapter's address. VPN down → address gone → no resolution (fail-closed), never via the normal adapter. **[to test with ProtonVPN]** Encrypted modes use CLUCKIFY's adapter-bound dialer.
- **No fallback:** engine or upstream down → SERVFAIL + tray warning + "Restore previous DNS". Never Windows' original DNS silently.
- **System-wide use (optional, admin, explicit approval):** set every active adapter's DNS to 127.0.0.1/::1, save the old values, restore on request or uninstall. Windows asks several adapters in parallel (smart multi-homed resolution), so leaving one adapter on the ISP's DNS leaks – all must be switched or the behaviour disabled by policy (shown, approved). **[to test]**
- **Leak blocking (optional):** CLUCKIFY-style WFP rule: outbound 53/853 only from CluckNS/Unbound. Only stricter, never edits Windows Firewall, ESET or ProtonVPN rules.
- **Browsers with their own DoH** (Firefox TRR, Chrome Secure DNS) bypass any system resolver – shown with a fix (turn off, or point them to a local DoH endpoint in a later stage). DoH to public resolvers can only be blocked by list (HaGeZi DoH list), not by port.
- **Port 53 conflicts** (Internet Connection Sharing, Hyper-V/Docker DNS): detect and explain, never kill another service.
- **ProtonVPN:** has its own DNS leak protection; loopback DNS is expected to work [assumption]; tested on/off/reconnect. ESET: no interaction expected [assumption].
- **Post-quantum TLS:** Go's TLS (used by CLUCKDNS) offers hybrid X25519+ML-KEM key exchange in current versions [to verify per Go version, see docs/POST_QUANTUM.md]; Unbound's DoT depends on the bundled OpenSSL version [to verify]. Reported per connection, never claimed in general.

## 6. Dashboard and logging
Requests, blocked, cache hit rate, response times, DNSSEC status, active mode, VPN/binding state, last leak-test result. **Stats in memory, query history off by default**, can be disabled completely; no external analytics or reporting.

## 7. Threat model (short)
Assets: what you look up, and answers you can trust. Adversaries: ISP/Wi-Fi operator (sniffing, injection), malicious upstream, cache poisoning, DNS rebinding against local devices, local malware changing DNS or bypassing it. Out of scope: a compromised Windows kernel; traffic analysis by the VPN provider.

## 8. Tests (required, results recorded as verified / simulated / assumption)
Leak test via a recording fake upstream (no packet to :53 outside CluckNS), VPN disconnect (no fallback), DNSSEC (`dnssec-failed.org`-style test zones → SERVFAIL), malformed and oversized responses (fuzz the front), cache-poisoning (random ports/IDs, 0x20 in Unbound), IPv6 leak, blocklist + CNAME cloaking, kill Unbound mid-query (restart, no fallback), CPU/RAM/latency with 1 M list entries.

## 9. Staged plan
1. **S0** – extract `dnscore` (CLUCKDNS + CLUCKFILTER) into a shared module; CLUCKIFY keeps passing its tests.
2. **S1** – CluckNS front on `127.0.0.1:5353` (no system change) with Encrypted Provider mode + filtering + in-memory stats; CLI test tool.
3. **S2** – Autonomous mode: bundled Unbound child (checksum-verified binary, generated config: DNSSEC, QNAME minimisation, no ECS, loopback only), supervision and restart.
4. **S3** – VPN binding/kill switch and Private Remote mode.
5. **S4** – system-wide switch with approval, restore, recovery; WFP leak rule.
6. **S5** – native GUI (tray, dashboard, DA/EN, themes), optional Windows service; LAN mode (off by default).
7. **S6** – CLUCKIFY/BAWK integration via manifest (CLUCKDNS, CLUCKFILTER, CLUCKAUDIT, CLUCKLINK, The Coop).
