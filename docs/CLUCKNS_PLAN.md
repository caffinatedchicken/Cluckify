# CluckNS – local DNS resolver for CLUCKIFY (research and plan)

Status: **idea + research only. No code.** Owner's idea 2026-12-20: "a self-hosted DNS, basically a localhost DNS with our own protection lists – not a paid one, with DoH and block lists." Fits the existing ROADMAP item "local resolver".

## What it is
A small resolver inside CLUCKIFY that listens on `127.0.0.1:53` and `[::1]:53`, answers from a cache, blocks domains on chosen lists, and sends everything else **encrypted** (DoH, later DoT/DoQ) to an upstream the user picks – optionally through a CLUCKIFY proxy port, so the ISP sees neither the names nor the upstream.

```
app → Windows DNS client → 127.0.0.1:53 CluckNS ─ blocked? → 0.0.0.0 / NXDOMAIN
                                              └ cache  → answer
                                              └ DoH (via CLUCKIFY proxy, optional) → upstream
```

## Building blocks found (2026-12-20)
| Option | Licence | Notes |
|---|---|---|
| **codeberg.org/miekg/dns** (v2) | BSD-3 | The Go DNS library; v2 moved to Codeberg, the GitHub v1 gets no new features and its author recommends migrating. Message parsing + UDP/TCP server. **Preferred base.** |
| AdguardTeam/dnsproxy | Apache-2.0 | Complete proxy with DoH/DoT/DoQ/DNSCrypt upstreams; heavy, many dependencies. Usable as a library or for ideas (Apache-2.0 → GPLv3 is allowed one way). |
| 0xERR0R/blocky | Apache-2.0 | Pi-hole-like Go blocker (lists, allow-lists, CNAME inspection, DoH/DoT/DoQ). **Ideas source**, not embedded. |
| AdGuard Home | GPLv3 | Full product with web UI; too big; ideas only. |
| DoH client | – | Go standard `net/http` (RFC 8484, `application/dns-message`), dialled through CLUCKIFY's own dialer so Proxy Lock applies. |

**Block lists** (downloaded by the user's choice, never bundled without checking each licence): HaGeZi (GPLv3, levels light → ultimate, separate Threat Intelligence Feeds and a DoH-bypass list), StevenBlack unified hosts (MIT). Formats to read: plain domains, hosts (`0.0.0.0 domain`), wildcard/adblock (`||domain^`). Allow-list always wins.

Recommendation: **own small resolver on miekg/dns v2 + own list matcher + `net/http` DoH**, ideas from blocky. Keeps the binary small, the code readable, every path under CLUCKIFY's rules.

## Rules (from the standing constraints)
- **No silent fallback.** When CluckNS is the system DNS and its upstream is down: queries fail with SERVFAIL and the tray/dashboard says so – never quietly switch to the ISP or plain DNS. A one-click "Restore previous DNS" is always there (recovery).
- **Administrative change only with approval.** Pointing a network adapter at 127.0.0.1 needs admin: shown first, previous settings saved, fully reversible. **Never touch the ProtonVPN adapter or AdGuard's settings**; when a VPN adapter owns DNS, CluckNS says so instead of fighting it.
- **No telemetry. Query log off by default**; when on, local only, plain language, auto-deleted after a chosen time.
- **Never claim more than is verified**: the dashboard shows what is actually tested (e.g. "DNS from Chrome goes through CluckNS: verified 12:04"), not what is hoped.

## Known bypasses – to state plainly in the UI
- Browsers with their own secure DNS (Firefox DoH/TRR, Chrome "Secure DNS") skip the system resolver. Options: tell the user how to turn it off, or let the browser use CluckNS as its DoH server (CluckNS can offer a local DoH endpoint later).
- Programs with hard-coded DNS (e.g. 8.8.8.8:53). Optional WFP rule: block outbound UDP/TCP 53 and 853 for everything except CluckNS – CLUCKIFY's own filter, stricter only.
- DoH to known public resolvers can only be blocked by domain/IP list (HaGeZi has a DoH-bypass list), not by port. Say so.
- IPv6: listen on `[::1]` too, or an IPv6 resolver from the router can win.

## Tests before it is called working
Automated (Windows CI): resolve via 127.0.0.1, blocked name returns 0.0.0.0/NXDOMAIN, allow-list beats block-list, cache TTL, upstream down → SERVFAIL (not plain fallback), DoH through a fake SOCKS5 that records requests (DNS leak test: no packet to port 53 outside CluckNS), list parsing for all three formats, huge list (1 M domains) memory and load time.
Owner on Windows: dnsleaktest-style check, ProtonVPN on/off, AdGuard on, Proxifier closed, sleep/resume, network change (Wi-Fi ↔ cable).

## Milestones (proposal)
1. **N1** – resolver + cache + one DoH upstream, port 5353 only (no system change), CLI test tool.
2. **N2** – block/allow lists (three formats), list download through CLUCKIFY proxy, signed-checksum where the list offers one.
3. **N3** – "Use CluckNS for this PC" with admin approval, saved/restorable adapter settings, fail-closed + recovery.
4. **N4** – optional WFP rule against hard-coded DNS; local DoH endpoint for browsers.
5. **N5** – dashboard: status light, blocked count, per-app view (with the Feather Brain idea later).
