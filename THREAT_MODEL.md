# Threat model

## Assets

1. The user's browsing destinations and metadata (which hosts, when, how much).
2. The user's real IP address while using a VPN or an upstream proxy.
3. Upstream proxy credentials.
4. Integrity of the user's system (CLUCKIFY must not weaken it).

## Trust boundaries

```
[ Applications on this PC ] ──loopback──▶ [ CLUCKPROXY ] ──▶ [ upstream proxy / VPN / Internet ]
         (semi-trusted)                    (trusted code)         (untrusted network)
                                ▲
                       [ config.json, logs ]  (user profile, trusted at rest only via OS ACLs + DPAPI)
```

## Adversaries and scenarios

| # | Adversary / event | Goal | Mitigation in 0.1 | Residual risk |
|---|---|---|---|---|
| T1 | Network observer (ISP, public Wi-Fi) | See destinations | Upstream chaining with remote DNS; no plaintext added by CLUCKIFY | Direct mode leaks DNS + SNI like any normal connection |
| T2 | VPN drops unexpectedly | Real IP exposed | Kill switch closes and refuses proxied traffic; fail-closed dialer | Non-proxied apps are unaffected (documented, shown in UI) |
| T3 | Misconfigured upstream | Silent direct fallback | No fallback route exists in code; tested | – |
| T4 | Device on the same LAN | Use the PC as an open proxy | Loopback-only by default; LAN opt-in with warning | User can opt in |
| T5 | Unwanted local process | Use the proxy to reach blocked hosts | Rules apply to every client, and per-app rules identify the PID | A process that is not blocked by a rule can use the proxy; no auth on loopback |
| T6 | Local malware | Bypass the proxy | **Out of scope for 0.1.** Requires WFP enforcement (roadmap 0.3) | Full bypass possible today |
| T7 | Malicious profile file | Inject bad rules or crash parser | JSON schema validation, size limit, password stripping, rule validation | Users can import a permissive profile |
| T8 | Theft of config file | Read upstream password | DPAPI, bound to the Windows user | An attacker running as the same user can decrypt |
| T9 | Log disclosure | Browsing history | Logging off by default, privacy mode, retention pruning, 0600 permissions | Logs on disk when enabled |
| T10 | Malicious destination server | Exploit the proxy parser | Go memory safety, Go's net/http request parser, timeouts, bounded headers | DoS by many slow connections, limited by the 1024 cap |
| T11 | Supply-chain attack | Trojanised dependency | Zero third-party dependencies | Go toolchain and Windows DLLs are trusted |
| T12 | Tampered download | Run a fake CLUCKIFY | Release checksums; reproducible `build.sh` | No code signing yet |

## Explicit non-goals (0.1)

Anonymity against a global adversary, protection against malware already running as the user, protection of traffic from apps that are not configured to use the proxy, and sandboxing (CLUCKBOX) are all out of scope.

## Privilege map

| Feature | Admin needed? | Kernel component? |
|---|---|---|
| CLUCKPROXY, rules, kill switch (proxy-level), monitor, TCP/UDP tables | No | No |
| Per-connection byte counters for *non*-proxied apps (`GetPerTcpConnectionEStats`) | Yes | No |
| System-wide app firewall via WFP filters | Yes (service) | No (built-in WFP filters) |
| Domain-based system-wide blocking, transparent redirection into the proxy | Yes | Yes: a WFP callout driver or WinDivert (signed driver) |
| Application isolation (CLUCKBOX) | Depends: AppContainer needs no admin; Windows Sandbox requires Pro/Enterprise and the optional feature | AppContainer: no |
