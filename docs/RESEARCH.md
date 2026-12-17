# Milestone 0.01 – research summary

This file covers the planning items from the original project brief. Stack, architecture and threat model are in [ARCHITECTURE.md](../ARCHITECTURE.md) and [THREAT_MODEL.md](../THREAT_MODEL.md). Dependencies and licenses are in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Windows APIs evaluated

| API | Use | Admin? | Notes |
|---|---|---|---|
| Winsock / Go `net` | Proxy listener and dialer | No | Used. |
| `GetExtendedTcpTable` / `GetExtendedUdpTable` (iphlpapi) | Owner PID per socket, system-wide view | No | Used. Polling-based; good enough at 1–3 s intervals. |
| `QueryFullProcessImageNameW` | Process names | No | Used, with a 30 s cache. Protected processes show as `pid N`. |
| `CryptProtectData` (DPAPI) | Secret storage | No | Used. |
| `Shell_NotifyIconW` | Tray and balloon notifications | No | Used. |
| **Windows Filtering Platform** (`FwpmFilterAdd0`, ALE layers) | Real per-app firewall, system kill switch | **Yes** | Planned for 0.3 in a separate service. Use dynamic sessions for automatic rollback. Filters need no driver; domain-aware blocking would need a callout driver. |
| Windows Firewall COM (`INetFwPolicy2`) | Per-app rules via the built-in firewall | Yes | Simpler than WFP but coarser, and changes persist in the user's firewall. Good fallback for "block app" in 0.3. |
| `GetPerTcpConnectionEStats` | Byte counters for non-proxied connections | Yes | Deferred. |
| DNS-Client ETW provider | Map IPs → domains for non-proxied traffic | Yes (ETW session) | 0.4. |
| AppContainer / LPAC (`CreateAppContainerProfile`) | CLUCKBOX isolation | No | Most promising native option. |
| Windows Sandbox (`.wsb`) | Disposable sessions | Feature install | Pro/Enterprise only. |

## Feature feasibility matrix

| Feature (from brief) | 0.1 | How / blocker |
|---|---|---|
| Local proxy 127.0.0.1:3686, configurable ports | ✅ | — |
| HTTP + HTTPS CONNECT + SOCKS5 | ✅ | SOCKS5 UDP later |
| Upstream chaining | ✅ | HTTP and SOCKS5, with auth |
| Proxifier compatibility | ✅ | Standard protocols |
| Adapter binding | ✅ | Source-address binding |
| IPv4 + IPv6 | ✅ | — |
| DNS leak prevention | ◐ | Remote DNS via upstream; direct mode uses the OS resolver (documented) |
| Fail-closed | ✅ | Tested |
| No TLS interception | ✅ | By design |
| Per-app rules | ◐ | Proxy-level only; system-level needs WFP (0.3) |
| IP/domain/port filtering, allow/blocklists, default-deny | ✅ | Proxy-level |
| Trusted network profiles | ◐ | Manual profiles; automatic switching in 0.4 |
| VPN adapter monitoring + kill switch | ◐ | Proxy-level; system-wide needs WFP |
| Real-time notifications | ✅ | Tray balloons, rate-limited |
| Temporary/permanent permissions | ✅ | 1 h / 24 h / permanent |
| Import/export profiles | ✅ | JSON, passwords stripped |
| Incoming connection control | ✗ | Needs WFP (0.3) |
| Monitor: process, IPs, domain, protocol, port, duration, bytes, status | ✅ / ◐ | Full for proxied traffic; system view shows endpoints and state, no bytes |
| Searchable logs, retention, privacy mode | ✅ | — |
| Dark mode, tray, rule editor, dashboards | ✅ | — |
| Skins | ◐ | Palette-based theming; external skin files later |
| CLUCKBOX | ✗ | Research (0.5+) |

## MVP definition (met by 0.1)

A user can run one portable `.exe` without admin rights, point a browser at `127.0.0.1:3686`, see every connection that browser makes with the owning process, block or allow a host or an app with one click, chain through a VPN's SOCKS5 proxy with remote DNS, and trust that a dead VPN or upstream never results in a direct connection. The UI never claims protection for traffic that does not use the proxy.

## Acceptance criteria and tests

| Criterion | Automated test |
|---|---|
| HTTP through proxy returns origin content and is recorded with app + bytes | `TestHTTPProxy` |
| HTTPS tunnel works without interception | `TestHTTPSConnectTunnel` |
| SOCKS5 with a domain name works | `TestSOCKS5WithDomain` |
| Block rule refuses SOCKS5 (rep 0x02) and CONNECT (403) and raises an event | `TestRulesBlock` |
| Default-deny only allows listed hosts | `TestDefaultDeny` |
| Chaining via SOCKS5 and HTTP upstream; upstream receives the host name | `TestUpstreamChainingSOCKSAndHTTP` |
| Dead upstream → failure, never direct | `TestUpstreamFailClosed` |
| Kill switch closes live tunnels, refuses new connections, recovers | `TestKillSwitch` |
| Missing bind adapter → failure | `TestBindMissingAdapterFailsClosed` |
| Stop releases every listener | `TestStopClosesEverything` |
| Non-loopback listen rejected without opt-in | `TestValidateRejectsLANWithoutOptIn` |
| Secrets encrypted at rest, never exported | `TestRoundTripAndProtection`, `TestProfileExportImportStripsPassword` |
| Corrupt config backed up | `TestBrokenConfigIsBackedUp` |
| Privacy log omits destinations; retention prunes | `TestLifecycleAndLogPrivacy` |

Manual (Windows): the checklist in DEVELOPMENT_STATUS → "Exact next step".
