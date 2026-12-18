# Architecture

## Technology decision

| Option | Verdict | Reason |
|---|---|---|
| **Go** | **Chosen for 0.x** | Memory-safe, single static `.exe`, no runtime to install, excellent networking stdlib, trivial cross-compilation, direct Win32 calls via `syscall` without cgo. Same language as Portmaster and wireguard-go, so their designs are easy to study. |
| Rust | Strong candidate for kernel-adjacent parts | Memory-safe and fast; best choice if CLUCKIFY ever needs its own WFP callout logic. Larger toolchain and slower iteration for UI. |
| C# / .NET | Not chosen | Good WinForms/WPF tooling, but needs the .NET runtime (or large self-contained builds) and is heavier at idle. |
| C / C++ | Not chosen for core | Required for WFP callout drivers, but memory-unsafe for a network-facing parser. Avoid unless writing a driver. |

UI: **native Win32 through `syscall`** – no Electron/WebView, no Qt, no third-party Go GUI library. Result: one ~4.7 MB executable, ~15–25 MB RAM at idle (expected; to be measured on real hardware, see DEVELOPMENT_STATUS).

## Layout

```
cmd/cluckify/          entry points: main_windows.go (GUI) and main_other.go (headless dev mode)
internal/gateway/      one independent proxy instance per endpoint, reconciled with the config
internal/proxy/        CLUCKPROXY: listener, protocol sniffing, HTTP/CONNECT, SOCKS5, upstream dialers, kill switch
internal/rules/        CLUCKBLOCKER rule engine (pure Go, OS-independent)
internal/monitor/      CLUCKMONITOR registry, statistics, events, JSONL logs with retention
internal/config/       JSON config, profiles, validation, import/export, secret protection hook
internal/netinfo/      adapter listing, VPN heuristic, adapter IPs
internal/winapi/       Windows-only: TCP/UDP owner tables, process names, DPAPI
internal/gui/          Windows-only: Win32 window, pages, tray, theming
internal/i18n/         English + Danish strings
assets/                icon, manifest, .rc
```

Dependency direction: `gui → proxy, monitor, rules, config, netinfo, winapi`; `proxy → rules, monitor, config, netinfo`. The core packages never import `gui` or `winapi`, so **every security-relevant component is testable on any OS** with `go test`.

## Data flow of a proxied connection

```
app ──TCP──▶ 127.0.0.1:3686 ──peek 1 byte──┬─ 0x05 → SOCKS5 handshake
                                            └─ else → HTTP request (CONNECT or absolute-URI)
   → monitor.Begin (identify client PID via GetExtendedTcpTable)
   → authorize: kill switch check → rules.Evaluate(host, port, app)
        blocked → 403 / SOCKS rep 0x02, monitor.Finish(blocked), event → tray notification
   → Dial: [bind adapter] → direct | upstream HTTP CONNECT | upstream SOCKS5 (hostname passed through)
        failure → error to client, never a fallback route
   → relay bytes both ways (counted), closer registered for kill switch
   → monitor.Finish(closed)
```

## Planned modules (Privacy Gateway, from 0.2)

```
                    ┌──────────── per-endpoint profile ─────────────┐
app ─▶ 127.0.0.1:3686 ─▶ CLUCKPROXY ─▶ CLUCKFILTER (blocklists) ─▶ rules ─▶ CLUCKDNS (DoH, cache) ─▶ dialer ─▶ upstream / adapter / direct
app ─▶ 127.0.0.1:3687 ─▶ CLUCKPROXY ─▶ …another profile…
                                   │
                                   └─▶ CLUCKMONITOR ─▶ CLUCKAUDIT (Verified / Assumed / Not protected)
```

- `internal/dns` – CLUCKDNS: DNS codec, DoH/DoT clients, cache, presets. Exposes `Resolve(ctx, host) ([]net.IP, error)`; the proxy dialer calls it instead of the OS resolver when the profile says so. Its HTTP client uses the **same dialer** as the profile (upstream/adapter), so DNS cannot leave by another route.
- `internal/filter` – CLUCKFILTER: list parsing, reversed-label suffix map, versioned list store with rollback. Evaluated **before** rules, so explicit allow rules can still override a list hit when the user wants that (configurable order).
- `internal/audit` – CLUCKAUDIT: each check returns `Verified | Assumed | NotProtected | Failed` plus the evidence; checks are pure functions over the live server so they are unit-testable.
- `proxy.Server` becomes one instance **per endpoint**; a small `gateway` package owns the set of instances and maps each to a profile.

All of these remain dependency-free and unprivileged. Details and categorisation: [docs/PRIVACY_GATEWAY.md](docs/PRIVACY_GATEWAY.md).

## Planned privileged architecture (0.3+, see docs/APP_PROTECTION.md)

```
Cluckify.exe (UI, unprivileged) ──named pipe (ACL: same user)──▶ cluckify-svc (LocalSystem)
        │                                                          ├─ WFP per-app permit/block filters: dynamic (Safe Recovery) or
        │                                                          │   persistent + boot-time (Strict Lockdown), one CLUCKIFY provider
        │                                                          ├─ state journal (expected filters) · cluckify-recover (emergency)
        │                                                          │   (ALE_AUTH_CONNECT / ALE_AUTH_RECV_ACCEPT, v4+v6)
        │                                                          ├─ always-permit: CLUCKIFY itself, its endpoints, its DoH/list downloads
        │                                                          └─ watchdog + recovery (remove all CLUCKIFY filters)
        └─ endpoints (CLUCKPROXY) unchanged ◀── apps "locked to proxy" can only reach 127.0.0.1:<endpoint>
0.4 option: WinDivert / callout driver for transparent redirect into an endpoint
```

Rule evaluation order (planned, proxy and service alike): **HARD DENY → quarantine (CLUCKBAN) → user rules → blocklists → profile default**. Port rules always refer to destination ports; replies are covered by WFP's stateful ALE flows.

## Key design rules

1. **Fail closed.** No code path turns a failed upstream, missing bound adapter or tripped kill switch into a direct connection. Tests cover each case.
2. **No TLS interception.** HTTPS is an opaque byte stream after `CONNECT`. There is no certificate code in the project.
3. **Honest reporting.** Rules live in the proxy, so the UI says so on every relevant page, and the system monitor labels non-proxied traffic as unprotected.
4. **Least privilege.** The manifest requests `asInvoker`. Nothing needs admin rights.
5. **Loopback by default.** A non-loopback listen address is rejected unless *Allow LAN* is explicitly enabled.
6. **Bounded resources.** At most 1024 concurrent connections (extra ones are refused, not queued), a 30 s handshake timeout, 2000 history entries in memory.
7. **Atomic config.** Config is written to a temp file and renamed. A corrupt config is backed up, not discarded.

## Concurrency model

- One goroutine per accepted connection plus two copy goroutines while relaying.
- Rules: `RWMutex`-guarded slice swapped atomically on change.
- Proxy settings: `atomic.Pointer[Settings]`. Changes apply to new connections; the kill switch watcher re-checks immediately.
- UI: single OS thread (`LockOSThread`). It polls the monitor once per second, so the network goroutines never touch window handles.

## Architectural decisions log

| # | Decision | Alternatives | Why |
|---|---|---|---|
| AD-1 | Go + raw Win32, zero third-party deps | walk/lxn, Wails, Fyne | Smallest attack surface and supply chain; dependency fetching was not even needed to build. |
| AD-2 | Single port for HTTP and SOCKS5 (first-byte sniffing) | separate ports | One address to configure; matches the spec's single default port 3686. |
| AD-3 | Proxy-level rules first, WFP later | WFP from day one | WFP needs admin, a service and careful rollback; the spec requires no system-wide changes in early phases. |
| AD-4 | First matching rule wins, new rules prepended | most-specific-wins | Predictable and visible in the UI ordering; users can reorder. |
| AD-5 | Plain HTTP: one request per client connection | keep-alive pooling | Each request is routed and accounted separately; simpler and safer. |
| AD-6 | DPAPI for upstream passwords | plaintext, custom crypto | OS-provided, bound to the Windows user, no key management. |
| AD-7 | Privacy features that need HTTPS content live in the browser (CLUCKCOMPANION), never in the proxy | TLS interception | MITM breaks end-to-end security and certificate pinning; explicitly excluded by the brief. |
| AD-8 | No bundled third-party blocklists; user adds lists, license shown first | ship lists in the .exe | Keeps CLUCKIFY offline-by-default and avoids redistributing data under mixed licenses. |
| AD-9 | No preselected DNS provider | default to one resolver | Choosing a resolver is a trust decision that belongs to the user. |
| AD-10 | Privileged features live in a separate service; filter lifetime follows a recovery policy | admin UI; one fixed lifetime | UI stays least-privileged. Dynamic sessions alone would silently fail open on a crash; persistent filters alone risk lockouts. |
| AD-15 | WFP via tailscale/wf (BSD-3), pinned commit, vendored with x/sys and netipx; only in cluckify-svc / cluckify-recover | own syscall bindings; stdlib only | Mature, production-used Go WFP API; pinning avoids API churn; the portable Cluckify.exe stays dependency-free. |
| AD-16 | CLUCKIFY never creates hard permits | hard permits to "guarantee" access | A hard permit can override other firewalls' blocks (ProtonVPN, Windows Firewall) – a silent bypass. |
| AD-17 | CLUCKTREE only inherits restrictions to child processes, never permissions | treat children independently | A protected app must not gain network access by starting another program. |
| AD-18 | Stage B tests WFP life cycle with a canary for a non-existent, admin-only path; the journal is re-read before every service action, and an emergency removal is recorded in it | test with a real app; in-memory state | Recovery must be proven before any real app is filtered, and a deliberate unlock must never be "repaired" away. |
| AD-19 | An endpoint whose profile has a selected blocklist that cannot be loaded stays closed; a manual start during list loading is deferred | run without the list and count it as "missing" | Fail closed: traffic must never pass without the lists the profile requires. |
| AD-20 | Program blocks run under ONE policy at a time (Safe or Strict); Strict blocks are applied as the complete persistent + boot-time set in one transaction; block = journal first, unblock = filters first; periodic integrity check repairs and reports | per-app policy; incremental adds; check only at start | Safe and Strict share the provider and sublayer (dynamic vs persistent), so mixing would need a transition that can leave a gap. Whole-set replace keeps rollback trivial. The write orders make every interruption end in "blocked", never in a silent unblock. A repaired gap is still reported, because the program was unprotected for a while. |
| AD-21 | Notifications: separate categories (info, blocked, security, critical); critical warnings on by default and independent; repeats grouped per key, pop-ups paced, critical first; unresolved critical warnings stay on the dashboard until resolved or acknowledged | one level (all / important / off) | A single "off" silenced lost-protection warnings together with ad-block noise (seen on Windows 2026-12-18). A pop-up alone is easy to miss, so the dashboard keeps the state. |
| AD-22 | Proxy enforcement = WFP "block all + one soft permit (TCP to the app's loopback port)" PLUS a proxy-side check of the client process on every port | WFP only; proxy only | WFP alone cannot stop loopback use of other ports when a VPN has hard permits (measured); the proxy alone cannot stop direct connections. Each layer covers the other's gap; neither changes other software's policies. |
| AD-23 | Enforcement, not routing: a locked app that is not configured to use its port has no network | redirect it transparently | Transparent redirection needs a driver (CLUCKROUTE, 0.4); silently routing would hide misconfiguration. Fail closed and say so. |
| AD-14 | Experimental traffic obfuscation lives in a separate, off-by-default module with audit level *research-stage* | mix into CLUCKDNS/proxy defaults | Production protection must stay measurable and licence-clean; unproven or patent-encumbered methods must not weaken trust in verified features. |
| AD-13 | Recovery policies: Safe Recovery (dynamic, reversions always announced) and Strict Lockdown (persistent + boot-time, default for protected apps) | dynamic-only | A protected app must never silently regain direct internet; all objects under one CLUCKIFY provider so recovery removes exactly ours. |
| AD-11 | Block/permit (WFP filters) before redirect (driver) | start with a driver | Most of the brief (block direct, ports, inbound, QUIC, DNS, VPN-only) needs no kernel code; a driver is only added for transparent routing. |
| AD-12 | Quarantine is defensive and local only; list hits never trigger it | auto-ban on any block | Avoids false positives from ordinary ad/tracker blocking; no counter-actions ever. |
