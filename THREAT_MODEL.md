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

### Additional threats for the Privacy Gateway (0.2+, planned mitigations)

| # | Adversary / event | Goal | Planned mitigation | Residual risk |
|---|---|---|---|---|
| T13 | Poisoned or hijacked blocklist source | Block legitimate sites, or allow-list malicious ones via a crafted list | ✅ 0.2: HTTPS only (incl. redirects), size + format validation, HTML rejection, SHA-256 shown and verified on load, 3 versions + rollback, failed updates keep the old version; lists can only *block* (`@@` ignored; allow comes from user rules) | A compromised upstream maintainer can still over-block |
| T14 | Encrypted DNS resolver fails or is blocked | Force fallback to plaintext DNS | ✅ 0.2: fail-closed per profile; fallback only if explicitly ticked (then not shown as encrypted); bootstrap IPs pinned in presets | User can tick fallback |
| T15 | Malicious or dishonest DNS resolver | Log or alter answers | User chooses provider; policies documented; DNSSEC-validating presets available | Trust in the chosen resolver |
| T16 | DoH bootstrap lookup leaks | Reveal resolver use via plaintext DNS | ✅ 0.2: presets carry bootstrap IPs; custom URLs (no bootstrap) resolve the resolver's own name via Windows once per connection | Custom URL without IP |
| T17 | External diagnostic service | Learn the user's IP / usage | External tests off by default, named before running, never automatic | User-initiated tests reveal the IP to that service |
| T18 | Another local user or app using a higher-privacy endpoint | Abuse a VPN-only route | Optional per-endpoint SOCKS5 auth and allowed-app list | Same-user malware |
| T19 | False sense of security | User believes all traffic is protected | ✅ 0.2: CLUCKAUDIT separates *Verified* / *Assumed* / *Not protected* / *Failed* using live tests and simulations; protection layer named on every indicator | Users ignoring warnings |
| T21 | Proxy loop (e.g. Proxifier redirecting CLUCKIFY into itself) | Resource exhaustion, system freeze | ✅ 0.2: connections from CLUCKIFY's own PID are refused; requests to connect to any CLUCKIFY listener are refused (PID-independent); self-test detects interception; documented Proxifier rule | Loops through external hops that end elsewhere |
| T20 | Anti-DPI features | Legal exposure, broken connections | Research only; never default; legal warning if ever offered | — |

### Planned modules (0.2.x–0.4): additional threats

| # | Threat | Planned mitigation |
|---|---|---|
| T22 | Self-lockout: a WFP rule cuts off the whole PC | Strict Lockdown only locks listed apps (system kill switch only when explicitly enabled), always-permit for CLUCKIFY/endpoints/recovery tool, auto-revert when *enabling* lockdown, panic/restore button, `cluckify-recover` emergency tool |
| T32 | Remote-triggered quarantine (a web page makes the browser hit forbidden ports; everything behind Proxifier is attributed to Proxifier.exe) cuts off the user's internet | Since 0.2.3 browsers and relays are warn-only by default; blocking them needs an explicit, confirmed opt-in; audit check "CLUCKBAN and browsers" |
| T36 | A protected app starts another executable (cmd, powershell, curl, updater) that has its own network access | CLUCKTREE (0.3 best effort via process-creation events; exact per-PID enforcement needs the 0.4 driver); audit reports children seen before their rule |
| T37 | Unauthorized rule change through the service pipe | Pipe DACL, client image-path + SID check, elevation required for weakening requests, journal + audit; Administrator/SYSTEM can still change WFP directly – detected, not prevented |
| T38 | App update moves the executable and silently drops its protection | Rules keep the path, are re-resolved; "rule target missing" in the audit |
| T39 | CLUCKIFY permits overriding ProtonVPN/Windows Firewall blocks | No hard permits (AD-16); WFP block-over-permit arbitration |
| T40 | A local non-admin process asks the service to change WFP rules | Write ops need an elevated client token; requests carry no paths/rules; remote clients rejected |
| T41 | A test rule accidentally affects real traffic | Canary path cannot exist (admin-only folder, checked); scope self-check of every CLUCKIFY filter; audit *failed* on any deviation |
| T42 | Emergency unlock silently undone at next service start (incl. interrupted recovery, journal write failure, concurrent service write) | Unlock recorded before deletion (journal moved aside if unwritable, nothing removed if neither works); shared admin-only lock; service re-reads the journal; partial results never reported as success |
| T47 | A program block silently ends (service crash/stop) | Safe Recovery by design for stage C: GUI watchdog notification within ~15 s, persistent dashboard line, start-up report naming the programs, audit *not protected* until acknowledged; never re-applied silently |
| T48 | Blocking a critical program breaks Windows or CLUCKIFY | Path validation: never CLUCKIFY's programs/folder, never critical Windows programs under the Windows directory; elevated only; max 4 |
| T49 | VPN hard permits override CLUCKIFY blocks | Measured: with ProtonVPN on, a blocked program could still reach CLUCKIFY's proxy over loopback. The proxy now refuses blocked programs itself (journal-based); CLUCKIFY never weakens other policies |
| T50 | Strict Lockdown filters removed or disabled by other software (or an admin tool) without the journal | Service checks every 30 s and at start; re-applies the complete set in one transaction; records an integrity event shown as a critical warning (pop-up + dashboard) and audit *not protected* until acknowledged; `cluckify-recover --tamper-test` verifies it. An Administrator can still stop it all – detected, not prevented |
| T51 | Crash/interruption during block or unblock leaves a program silently unblocked | Block writes the journal before the filters, unblock removes the filters before the journal; start-up repair applies whatever the journal says. Every interruption ends in "blocked" |
| T52 | Lockout: a Strict block that cannot be lifted | Unblock (GUI/CLI), and the standalone emergency tool removes only CLUCKIFY objects and records the unlock first, so the block is not re-created; critical Windows programs and CLUCKIFY's own programs can never be blocked |
| T53 | Important warnings drowned or silenced with ordinary notifications | Separate categories; critical on by default and independent; turning it off needs a confirmation; grouping and pacing against floods; dashboard keeps unresolved critical warnings |
| T60 | Software with its own network driver (Proxifier, AdGuard, WinDivert, download managers) takes a locked program's connections before CLUCKIFY's soft WFP blocks apply – **measured with Proxifier (2026-12-18): a locked curl reached the internet directly** | CLUCKIFY never overrides other software (no hard actions, never changes their rules): such software is detected by its WFP provider and reported (audit *not protected*, critical dashboard warning, test-script pre-check); background observation flags connections that do not go to the bound port; users exclude locked programs in that software or close it |
| T54 | A locked app bypasses its port via another CLUCKIFY port | WFP permits only its own port; the proxy refuses it on every other port by process identity (covers VPN hard permits on loopback) |
| T55 | A locked app bypasses the proxy via direct DNS, DoT, QUIC/UDP, IPv6 or the LAN | WFP blocks all of its connect/accept traffic except TCP to its port, both families. DNS resolved for it by the Windows DNS client is not attributable to the app – reported *assumed*, remote DNS through the proxy recommended |
| T56 | Another program takes the locked app's place (replaced file at the same path) | SHA-256 recorded at binding; change → critical integrity warning, audit *not protected*; the path still only reaches the endpoint, whose profile applies |
| T57 | Proxy stops or VPN drops and the locked app falls back to direct internet | No fallback by construction (only the port is permitted); critical warning when a binding's port is not running; kill switch per profile |
| T58 | A permit that allows more than intended (wrong port, extra destination, hard permit) | Scope check accepts only the exact 4-condition soft permit of a recorded binding; anything else → audit *failed*, operations refused |
| T59 | Audit claims enforcement from configured rules alone | Enforcement is *verified* only by observing the app's established TCP connections; *failed* on any connection elsewhere; UDP/DNS/boot stay *assumed* |
| T46 | Strict Lockdown silently switched off by changing the service's start type (tuning tools) | Verified risk with a service-linked provider → provider has no service name (alpha.7); disabled filters are repaired at service start and reported *not protected* by the audit |
| T45 | Policy switch leaves a gap (Safe dropped, Strict fails) | Direct Safe ↔ Strict switching refused until a safe transition exists |
| T43 | Tampered journal makes the service re-create or drop rules | Journal ACL (users read-only) + SHA-256 integrity; on failure no automatic action, error reported |
| T44 | Blocklist file missing/corrupt → traffic passes unfiltered | Endpoint kept closed with the reason (AD-19); integrity check on every load |
| T29 | Silent fail-open: the service crashes or is killed (also by malware) and protected apps regain direct internet | Strict Lockdown (persistent + boot-time filters) is the default for protected apps; Safe Recovery reversions are always announced (watchdog, unclean-shutdown warning, log, audit "not protected") |
| T30 | Gap during boot before the service starts | Boot-time filters hand over atomically to persistent filters; audit records the state at each boot |
| T31 | Stale or tampered persistent filters (wrong rules survive) | State journal comparison and repair, one provider GUID, transactions, audit "expected filters present" |
| T23 | Compromise of the privileged service | Minimal named-pipe API with ACL, input validation, no network listeners, no plugin loading; UI unprivileged |
| T24 | False-positive quarantine disrupts work (0.2.2: implemented as described) | Ad/tracker list hits excluded, conservative thresholds, whitelist, one-click release, reason shown, temporary by default |
| T25 | Quarantine used as an attack (spoofed violations) (0.2.2: implemented for proxied traffic) | Only local, app-attributed events count; never quarantine CLUCKIFY or system-critical processes; rate limits |
| T26 | App bypasses via QUIC/UDP, direct DNS or IPv6 | WFP anti-bypass filters per profile (0.3); audit checks for each |
| T27 | Driver risk (stability, signing, supply chain) | Prefer WFP filters; driver only for transparent routing, using a signed, maintained component (WinDivert) unless an own driver is justified |
| T28 | Overclaiming exploit protection | CLUCKSHIELD documented as attack-surface reduction only; no zero-day claims; audit wording |

### Research areas (no protection claimed)
| # | Threat | Status |
|---|---|---|
| T33 | Website/traffic fingerprinting from packet sizes and timing | Not protected by CLUCKIFY. Needs a cooperating tunnel endpoint; see docs/TRAFFIC_PRIVACY.md |
| T34 | VPN protocol fingerprinting by DPI | Not protected; VPN provider's responsibility; CLUCKIFY may only inform |
| T35 | Harvest-now-decrypt-later on DNS | DoH offers hybrid X25519MLKEM768 (Go default) – negotiation not yet verified; see docs/POST_QUANTUM.md |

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
