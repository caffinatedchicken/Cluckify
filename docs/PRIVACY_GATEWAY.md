# CLUCKIFY Privacy Gateway – expansion plan

_Status: planning document · added 2026-12-17 · extends the original project vision_

**Progress:** multiple endpoints ✅ (0.2.0-alpha.1) · CLUCKDNS DoH ✅ (0.2.0-alpha.2) · CLUCKFILTER v1 ✅ (0.2.0-alpha.3) · CLUCKAUDIT v1 ✅ (0.2.0-alpha.4)

This document turns the "Privacy Gateway" feature brief into a staged, verifiable plan. **Nothing described here is implemented yet** unless it is marked ✅ (already shipped in 0.1). The rule from the brief applies everywhere: *never report protection as active unless the enforcement mechanism is operational.*

---

## 1. What a local proxy can and cannot see

This sets the technical ceiling for every feature below.

| Layer | What CLUCKIFY sees | Consequence |
|---|---|---|
| SOCKS5 with host name (`socks5h`) / HTTP `CONNECT host:port` | Destination **host name** and port | Host/domain filtering and blocklists work; CLUCKDNS can resolve the name (encrypted) |
| SOCKS5 with IP only | Destination **IP** and port | The client already did its own DNS → CLUCKDNS cannot help; CLUCKAUDIT reports "client resolves locally" |
| HTTPS payload | **Nothing** (opaque TLS) | No URL paths, query strings, cookies or page content. Tracking-parameter removal, cookie isolation and cosmetic filtering are **only** possible in the browser (CLUCKCOMPANION) |
| Plain HTTP | Full request | Rare today; header cleanup is possible but low value |
| Apps not using the proxy | Nothing (except the read-only system table) | Needs OS enforcement (WFP service, roadmap) |

CLUCKIFY will **never** add TLS interception, root certificates or HTTPS decryption, mandatory or optional. Anything that needs page content belongs in the browser.

## 2. Protection-layer vocabulary (used in UI and docs)

Every status indicator names exactly one of these layers:

1. **Proxy-level**: enforced by CLUCKPROXY for traffic that uses it.
2. **DNS-level**: CLUCKDNS answers/blocks names it resolves.
3. **OS firewall**: enforced by Windows (WFP), only with the optional service.
4. **Browser-level**: enforced by the browser or the CLUCKCOMPANION extension.
5. **VPN transport**: provided by the user's VPN; CLUCKIFY only *observes* it.
6. **HTTPS end-to-end**: provided by the website; CLUCKIFY only *observes* it.

## 3. Feature categorisation

### Core MVP – target 0.2 "Privacy Gateway MVP"
Small, testable, no admin rights, no new dependencies.

| Feature | Module | Notes |
|---|---|---|
| Multiple simultaneous proxy endpoints, each bound to a profile (e.g. 3686 Maximum, 3687 Balanced, 3688 VPN-only) | CLUCKPROXY | Generalises today's listener list; per-listener `Settings` + rule engine |
| Profile create / rename / **duplicate** / import / export | Profiles | Create/import/export ✅; rename via name field ✅; duplicate = new |
| Per-profile: rules, upstream, adapter, kill switch, fail-closed policy, logging level | Profiles | Most fields ✅ today, but they apply globally; move them to per-endpoint |
| "Direct connections allowed?" switch per profile (VPN-only profile = upstream or bound adapter required, else refuse) | CLUCKPROXY | Explicit control over direct internet access |
| **CLUCKDNS: DoH client** used by the proxy to resolve host names in direct mode, with local cache (TTL-respecting, size-capped) | CLUCKDNS | Go stdlib `net/http` + a small DNS wire-format codec; HTTP/2, bootstrap IPs to avoid plaintext lookups |
| CLUCKDNS **fail-closed**: if the encrypted resolver fails, the connection fails (no silent fallback to Windows DNS), configurable per profile | CLUCKDNS | Default ON in "Maximum", OFF in "Compatibility" |
| DNS through the upstream proxy (DoH request itself tunnelled via the profile's upstream / bound adapter) | CLUCKDNS | Same dialer as CLUCKPROXY |
| Verified DNS presets (section 4) + custom DoH URL | CLUCKDNS | |
| **CLUCKFILTER v1**: local blocklists (hosts, plain-domain and adblock-domain `||example.com^` formats), wildcard/subdomain matching, de-duplication, custom allow/deny lists, per-profile selection | CLUCKFILTER | Suffix-map lookup, O(labels) per query; memory budget ~50 MB for 1M domains |
| Blocklist **manual** update from a user-chosen URL, with size limit, format validation, SHA-256 shown, keep last 3 versions, one-click rollback | CLUCKFILTER | No automatic network activity |
| **CLUCKAUDIT v1 (local tests only)**: proxy reachability per endpoint, upstream-failure simulation, fail-closed check, kill-switch simulation, blocklist hit test, CLUCKDNS resolver test, "client sends IPs vs. names" detection, list of non-proxied connections | CLUCKAUDIT | Results labelled *Verified* (test executed and passed) vs. *Assumed* (configured but not testable) vs. *Not protected* |

### Near-term – 0.3 / 0.4
| Feature | Notes |
|---|---|
| DNS over TLS (DoT) | stdlib `crypto/tls`; straightforward |
| Scheduled blocklist updates | Opt-in only; per-list schedule; same validation + rollback |
| Per-application exceptions in blocklists | Uses existing PID/app identification |
| DNS latency benchmark | Measures configured resolvers only, on user request |
| Optional **external** diagnostics: public IP check, DNS-leak test, IPv6 reachability | Each test names the third-party service before running; off by default; never runs automatically |
| False-positive reporting | Opens the blocklist project's issue page with the domain pre-filled; nothing is sent by CLUCKIFY itself |
| WFP service (`cluckify-svc`): OS-level app firewall and real system-wide kill switch | See ROADMAP; the only admin component |
| Incoming connection monitoring | Read-only first (listening sockets already shown), then WFP |
| Signed releases + signed blocklist bundle manifest | Code signing via an OSS signing programme; minisign/Ed25519 for data |

### Long-term
| Feature | Notes |
|---|---|
| **CLUCKCOMPANION** browser extension (Firefox + Chromium MV3) | Connection status, automatic proxy config, tracking-parameter removal, WebRTC policy, diagnostics. Uses built-in browser mechanisms only |
| Browser policy templates | Firefox `policies.json`, Chromium/Edge registry policies, e.g. DoH settings, WebRTC IP handling, telemetry. Generated as files for the user to apply; CLUCKIFY does not silently change browser config |
| DNS over QUIC (DoQ) / DoH3 | Needs a QUIC stack (e.g. quic-go, verify license first); only if users need it, since DoH/DoT cover the privacy goal |
| VPN-provided DNS detection | Read adapter DNS servers and prefer them when the VPN profile is active |
| Telemetry/OS-telemetry block profiles | Built from verified, licensed lists (section 5), clearly labelled as DNS/proxy-level only |

### Experimental research (no implementation commitment)
| Topic | Position |
|---|---|
| Anti-DPI techniques (e.g. TCP/TLS ClientHello fragmentation as in GoodbyeDPI) | Research note only. Legality differs by country; techniques can break connections and some need a packet driver (WinDivert). If ever offered: opt-in, off by default, with a clear legal warning, and never enabled by a profile preset |
| Browser fingerprinting | Only via browser-native protections (Firefox `resistFingerprinting`/FPP, Brave-style farbling is out of scope). Custom tweaks make users *more* unique; CLUCKIFY will not claim fingerprinting protection |
| Cookie isolation | Browser-native only (Firefox Total Cookie Protection, container tabs). The proxy cannot see HTTPS cookies |
| Cosmetic ad filtering | Recommend established extensions instead of re-implementing them |
| CLUCKBOX isolation | See ROADMAP (AppContainer / Windows Sandbox research) |

## 4. CLUCKDNS presets (verified 2026-12-17)

Endpoints and policies must be re-verified before each release. Presets ship **disabled** until the user picks one; there is no default third-party resolver.

| Preset | DoH endpoint | DoT host | Filtering | Privacy notes (from provider documentation) |
|---|---|---|---|---|
| Quad9 Secure | `https://dns.quad9.net/dns-query` | `dns.quad9.net` | Malware blocking, DNSSEC | States it never logs end-user IPs; Swiss non-profit; also DoQ/DoH3 |
| Quad9 Unsecured | `https://dns10.quad9.net/dns-query` | `dns10.quad9.net` | None (DNSSEC only) | Same policy |
| Cloudflare 1.1.1.1 | `https://cloudflare-dns.com/dns-query` | `one.one.one.one` | None | Commits not to write querying IPs to disk; independent privacy examination. Endpoint confirmed in Cloudflare's DoH docs (2026-12-17) |
| AdGuard DNS – Default | `https://dns.adguard-dns.com/dns-query` | `dns.adguard-dns.com` | Ads + trackers | Free; also offers DoQ. Server software is AGPLv3 open source |
| AdGuard DNS – Unfiltered | `https://unfiltered.adguard-dns.com/dns-query` | `unfiltered.adguard-dns.com` | None | |
| AdGuard DNS – Family | `https://family.adguard-dns.com/dns-query` | `family.adguard-dns.com` | Ads, trackers, adult, safe search | |
| Control D – Unfiltered | `https://freedns.controld.com/p0` | `p0.freedns.controld.com` | None | Free resolvers: provider states no query logging; core service closed source |
| Control D – Malware | `https://freedns.controld.com/p1` | `p1.freedns.controld.com` | Malware | |
| Control D – Ads | `https://freedns.controld.com/p2` | `p2.freedns.controld.com` | Malware + ads | |
| Custom | user-entered `https://…` | user-entered | — | Validated: HTTPS only, no credentials in URL |

**Removed: Mullvad DNS.** Mullvad shut down its public encrypted DNS service on 2 November 2026 and now recommends Quad9. Do not add it back.

Candidate for later evaluation: HaGeZi DNS (free, non-commercial EU resolvers run by an individual): check capacity, policy and terms first.

## 5. Blocklist sources (licenses checked 2026-12-17)

CLUCKIFY **bundles no third-party list** in its download. Lists are fetched only when the user adds them, and the list's license is shown before the first download.

| List | License | Compatible / usable | Notes |
|---|---|---|---|
| HaGeZi DNS Blocklists | GPL-3.0 | ✅ Yes (same license) | Tiers light → ultimate plus Threat Intelligence Feeds; recommended default suggestion |
| StevenBlack hosts | MIT for Steven Black's own list; **the unified file aggregates sources with their own licenses** (e.g. AdAway CC BY 3.0) | ⚠️ Usable on user download; attribution for each source must be shown | Do not bundle |
| OISD | **Unclear**: sources disagree (GPL-3.0 listed by one directory, "All Rights Reserved / none" by another) | ⚠️ Not bundled; user may add the URL themselves | Re-check `oisd.nl` terms before ever suggesting it |
| Others (e.g. The Block List Project – Unlicense) | Per list | Evaluate individually | |

Upstream **data** licenses matter separately from tool licenses: a GPL tool can download a CC-BY list, but redistribution of that list must keep its attribution.

## 6. Reusable components (candidates, not dependencies)

Policy unchanged: zero third-party Go modules today. Each candidate below must be justified, license-verified and listed in THIRD_PARTY_NOTICES before use.

| Need | Preferred | Fallback candidate | License (verify before use) |
|---|---|---|---|
| DNS wire format | Own minimal codec (A/AAAA/CNAME/HTTPS, ~300 lines + fuzz tests) | `golang.org/x/net/dns/dnsmessage` | BSD-3-Clause (Go authors) |
| DoH/DoT | Go stdlib (`net/http`, `crypto/tls`) | — | BSD-3-Clause |
| DoQ | Postpone | `quic-go` | MIT (verify) |
| Blocklist parsing | Own (simple formats) | — | — |
| Data signatures | Ed25519 in stdlib (`crypto/ed25519`) | — | BSD-3-Clause |

## 7. Security requirements mapping

| Requirement | Plan |
|---|---|
| Protection against unauthorised remote access to the proxy | ✅ loopback-only default + LAN opt-in; 0.2 adds per-endpoint optional SOCKS5 username/password and an "allowed client apps" list |
| Minimal logging by default | ✅ logging off by default; 0.2 adds per-profile log level (off / blocked only / all) |
| Secure credential storage | ✅ DPAPI |
| Secure blocklist updates | HTTPS only, size cap, format validation, SHA-256 display, versioned storage + rollback; later Ed25519-signed manifests |
| Signed updates | No auto-update planned; releases signed when an OSS signing programme is available |
| Privileged/UI separation | WFP service only (0.3); UI stays unprivileged; named pipe with ACL |
| Offline capability | All filtering works from local files; no feature requires a network service except the DNS resolver the user chooses |
