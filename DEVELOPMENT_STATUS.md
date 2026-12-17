# Development status

_Last updated: 2026-12-17 · version 0.1.0_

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
3. Begin 0.2 with the smallest independent slice: **multiple endpoints with per-endpoint profiles** (refactor `proxy.Server` settings into per-instance profiles + tests), then CLUCKDNS DoH with fail-closed, then CLUCKFILTER v1, then CLUCKAUDIT v1. One checkpoint (tests green + release) after each.
4. Start the 0.3 design note for `cluckify-svc` (WFP dynamic session, named-pipe protocol, rollback tests) before writing any service code.
