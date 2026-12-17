# Roadmap

## ✅ 0.1 – Proxy MVP (this release)
- CLUCKPROXY: HTTP, HTTPS CONNECT and SOCKS5 on one port, IPv4/IPv6, upstream HTTP/SOCKS5 chaining with auth, adapter binding, fail-closed
- CLUCKBLOCKER (proxy-level): app/host/domain/IP/CIDR/port rules, allowlist/blocklist mode, temporary rules, profiles, import/export, kill switch
- CLUCKMONITOR: live proxied connections, system-wide read-only view with "not protected" marking, logs with retention and privacy mode
- Native Win32 UI, dark/light theme, tray, English/Danish

## 0.2 – Polish and confidence
- Test on real Windows 10 22H2 and Windows 11 24H2 hardware (DPI 100–200 %, dark/light)
- Measure CPU, RAM and throughput; publish the numbers
- GitHub Actions: `go test`, `go vet`, reproducible Windows build, SHA-256 checksums for releases
- SOCKS5 username/password auth on the listener (optional), SOCKS5 UDP ASSOCIATE
- Rule editing in place, rule search, wildcard app paths
- Optional "run at sign-in" (per-user Run key, opt-in)
- Code signing (e.g. SignPath Foundation for OSS)

## 0.3 – System-wide enforcement (opt-in, separate service)
- `cluckify-svc` Windows service (the only elevated component), talking to the UI over a named pipe with an ACL
- WFP **filters** (no driver) using `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`: per-app allow/block, default-deny, and a real system-wide kill switch ("only the VPN adapter may reach the Internet")
- Dynamic WFP sessions (`FWPM_SESSION_FLAG_DYNAMIC`) so every filter disappears automatically if the service crashes; tested rollback
- Clear separation in the UI: *proxy-level* vs. *system-enforced* protection
- Connection prompts for unknown apps (allow once / always / block)

## 0.4 – Smarter visibility
- Domain attribution for non-proxied traffic via the DNS-Client ETW provider (no driver)
- Per-app traffic graphs; trusted-network profiles that switch automatically by Wi-Fi SSID/gateway
- Blocklist subscriptions (local files only; downloads only with explicit consent)

## 0.5+ – CLUCKBOX research
- Evaluate **AppContainer / LPAC** (no admin, Windows-native capability model) for isolated browser and app sessions
- Evaluate **Windows Sandbox** (`.wsb` configs) for disposable sessions on Pro/Enterprise
- Study Sandboxie Classic (GPLv3) design; do **not** build a custom security boundary without a written threat model and review
- Transparent redirection into CLUCKPROXY via a signed WFP callout driver or WinDivert, only after an external review

## Not planned
Telemetry, accounts, cloud features, ads, subscriptions, TLS interception.
