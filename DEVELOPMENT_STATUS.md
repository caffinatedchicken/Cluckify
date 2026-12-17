# Development status

_Last updated: 2026-12-17 · version 0.2.0-alpha.2_

## 0.2.0-alpha.2 – CLUCKDNS (checkpoint 2)

- [x] `internal/dns`: dependency-free DNS-over-HTTPS client (RFC 8484 POST, ID 0, EDNS(0) padding to 128 bytes), response parser with compression and CNAME chains, A+AAAA in parallel, TTL cache (30 s–1 h, negative caching, size cap). Fuzzed (~144k inputs, no crash).
- [x] Verified presets (Quad9 ×2, Cloudflare, AdGuard ×3, Control D ×3) with **bootstrap IPs**, so the resolver's own name is never looked up in plaintext. No preset is selected by default.
- [x] Per-profile DNS setting (Windows DNS / preset / custom DoH URL, optional plaintext fallback). Each endpoint gets its **own** resolver instance and cache; DoH queries leave through the profile's bound adapter.
- [x] Fail-closed: if encrypted DNS fails, the connection fails – never a silent fallback to Windows DNS (unless the user ticks fallback). Invalid DNS settings stop only that endpoint.
- [x] Upstream profiles keep remote DNS (the local resolver is never used).
- [x] UI: DNS selector on *Profiles*, DNS column and "encrypted DNS" indicator on *Endpoints* (shown only when DoH without fallback, or remote DNS via upstream).
- [x] Tests: 39 passing (`-race`), incl. "resolver failure never falls back to the OS" and "upstream ignores the local resolver".
- [ ] Not verifiable in the build sandbox: live queries to public resolvers (outbound network blocked there). Verify on Windows: profile → DNS "Quad9 Secure", browse via the endpoint, check `on.quad9.net`.

## 0.2.0-alpha.1 – multiple endpoints (checkpoint 1 of the Privacy Gateway MVP)

- [x] Config: endpoints are first-class (`id`, `name`, `listen`, `enabled`, `profile`); automatic migration of the 0.1 `listen` list; validation (unique ids/names/addresses, loopback unless Allow LAN, existing profile); helpers to add/clone/delete endpoints and rename/clone/delete profiles. Cloning an endpoint clones its profile, so settings are independent.
- [x] Profiles: `denyDirect` (fail closed unless upstream or bound adapter) and `logMode` (all / blocked / off).
- [x] `internal/gateway`: one `proxy.Server` per endpoint, reconciled on every config change (start/stop/restart/remove individually), one rule engine per profile, per-endpoint statuses.
- [x] Isolation: start errors are recorded per endpoint; kill switch and stop close only that endpoint's connections; connections are always handled by the endpoint they arrived on.
- [x] Monitor: per-endpoint statistics; connections carry endpoint + profile; per-profile log mode.
- [x] UI: new *Endpoints* page, *Profiles* page (duplicate, direct-connections switch, log mode), profile selector on *Rules*, endpoint column in *Connections*, aggregated header status.
- [x] Tests: 27 tests; new gateway tests prove independence, failure isolation, no direct fallback, and live reconfiguration. Headless smoke test with three endpoints confirmed block / allow / deny-direct per profile.

## Completed

- [x] Repository structure, GPLv3 license, documentation set
- [x] CLUCKPROXY core (`internal/proxy`): HTTP, CONNECT, SOCKS5 (domain/IPv4/IPv6), upstream HTTP and SOCKS5 (with auth, remote DNS), adapter binding, kill switch watcher, connection cap, timeouts
- [x] CLUCKBLOCKER engine (`internal/rules`): host/subdomain/IP/CIDR/port/app matching, first-match ordering, default policy, expiry, hit counters
- [x] CLUCKMONITOR (`internal/monitor`): registry, statistics, events, JSONL logs, retention, privacy mode, search
- [x] Config (`internal/config`): validation (loopback guard), atomic save, corrupt-file backup, DPAPI hook, profile import/export
- [x] Windows integration (`internal/winapi`): TCP/UDP owner tables (v4/v6), process names, client-PID lookup with cache, DPAPI
- [x] Win32 GUI (`internal/gui`): 8 pages, virtual list views, owner-drawn buttons, dark/light theme, tray with notifications, single instance, crash log
- [x] Automated tests: 21 tests incl. end-to-end proxy tests (HTTP, HTTPS tunnel, SOCKS5, rules, default-deny, chaining through a second proxy for both upstream types, fail-closed upstream, kill switch trip/recover, missing bind adapter). All pass with `-race`.
- [x] Windows x64 build (`build.sh`) with icon, manifest (comctl32 v6, asInvoker, DPI-aware) and version info

## Verification gaps (be honest)

- The GUI was **compiled and statically reviewed but not yet run on real Windows**: the build environment's Wine crashed before starting any program. First task for 0.1.1: launch on Windows 10 and 11, walk every page, and check dark mode on list headers and combo boxes.
- Resource usage is estimated, not measured.

## Known issues / limitations

- List view headers may stay light in dark mode on some Windows builds (theme-dependent).
- Plain-HTTP requests use one request per client connection (by design; slight overhead).
- `UDP ASSOCIATE` (SOCKS5 UDP) is not implemented.
- The language change requires a restart.
- No code signing, so SmartScreen warnings are expected.

## Planning added 2026-12-17

- Privacy Gateway brief incorporated: [docs/PRIVACY_GATEWAY.md](docs/PRIVACY_GATEWAY.md) (categorised features, verified DNS presets, blocklist licenses, reusable components), ROADMAP, ARCHITECTURE (planned modules + AD-7…AD-9) and THREAT_MODEL (T13–T20) updated.
- Verification finding: Mullvad's public encrypted DNS was discontinued on 2 Nov 2026 and is excluded from presets. OISD's license is unclear, so it is not suggested.
- CI added: tests + Windows build on every push, automatic GitHub Release once per version.

## Exact next step

1. Run `dist/Cluckify.exe` on Windows 11, configure Firefox with SOCKS5 `127.0.0.1:3686` + "Proxy DNS", browse, block a host from *Connections*, and confirm the block, the notification and the System monitor marking.
2. Fix any UI issues found, then add a GitHub Actions workflow (`go test ./...` + `./build.sh` + checksum) and tag `v0.1.1`.
3. Continue 0.2: ~~multiple endpoints~~ (alpha.1) → ~~CLUCKDNS DoH~~ (alpha.2) → **CLUCKFILTER v1** (next: local blocklists per profile, HaGeZi suggested, manual update with SHA-256 + rollback) → CLUCKAUDIT v1. One checkpoint (tests green + release) after each.
4. Start the 0.3 design note for `cluckify-svc` (WFP dynamic session, named-pipe protocol, rollback tests) before writing any service code.
