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

## 0.3 – System-wide enforcement (opt-in, separate service) + DNS/filter extras
- DNS over TLS; opt-in scheduled blocklist updates; per-app blocklist exceptions; DNS benchmark
- Optional, clearly identified external diagnostics (public IP, DNS-leak, IPv6) – off by default
- `cluckify-svc` Windows service (the only elevated component), talking to the UI over a named pipe with an ACL
- WFP **filters** (no driver) using `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`: per-app allow/block, default-deny, and a real system-wide kill switch ("only the VPN adapter may reach the Internet")
- Dynamic WFP sessions (`FWPM_SESSION_FLAG_DYNAMIC`) so every filter disappears automatically if the service crashes; tested rollback
- Clear separation in the UI: *proxy-level* vs. *system-enforced* protection
- Connection prompts for unknown apps (allow once / always / block)

## 0.4 – Smarter visibility
- Domain attribution for non-proxied traffic via the DNS-Client ETW provider (no driver)
- Per-app traffic graphs; trusted-network profiles that switch automatically by Wi-Fi SSID/gateway
- Blocklist subscriptions (local files only; downloads only with explicit consent)

## Long-term
- **CLUCKCOMPANION** browser extension (Firefox + Chromium MV3): status, auto proxy config, tracking-parameter removal, WebRTC policy, diagnostics
- Browser policy templates (Firefox `policies.json`, Chromium/Edge policies) generated for the user to apply
- DNS over QUIC / DoH3 if needed; VPN-provided DNS detection; telemetry block profiles from licensed lists

## Experimental research (no commitment)
- Anti-DPI techniques (legal + safety review first; never on by default)
- Fingerprinting and cookie isolation only via browser-native mechanisms; cosmetic filtering via established extensions

## 0.5+ – CLUCKBOX research
- Evaluate **AppContainer / LPAC** (no admin, Windows-native capability model) for isolated browser and app sessions
- Evaluate **Windows Sandbox** (`.wsb` configs) for disposable sessions on Pro/Enterprise
- Study Sandboxie Classic (GPLv3) design; do **not** build a custom security boundary without a written threat model and review
- Transparent redirection into CLUCKPROXY via a signed WFP callout driver or WinDivert, only after an external review

## Not planned
Telemetry, accounts, cloud features, ads, subscriptions, TLS interception or root certificates (mandatory or optional), bundled third-party blocklists, automatic network activity the user did not enable.
