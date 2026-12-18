# CLUCKIFY 0.3 – WFP enforcement plan (CLUCKROUTE / CLUCKGUARD / CLUCKTREE)

_Status: planning · 2026-12-17 · nothing here is implemented. Companion to docs/APP_PROTECTION.md (§5a recovery policies)._

Principles: **minimal privileged code, no silent bypass, nothing system-wide without explicit approval, every step testable in isolation.** The portable proxy mode (Cluckify.exe, no admin, no service) stays a fully independent option and keeps working without any of this.

---

## 1. Library evaluation (done 2026-12-17, repositories cloned and inspected)

| Candidate | Language / licence | Use for CLUCKIFY |
|---|---|---|
| **tailscale/wf** (formerly inet.af/wf) | Go, **BSD-3-Clause** | **Selected.** Go API for WFP sessions, providers, sublayers and rules; supports dynamic sessions, persistent and boot-time filters, hard/soft actions, ALE app-ID conditions, security-descriptor values and drop events. Used in production by Tailscale; the README warns that API stability is not guaranteed and some functionality is missing → **pin a commit and vendor it**. HEAD (Dec 2026) needs Go 1.26; commit `6fbb0a6` (2024, `go 1.18`) builds **offline with Go 1.24** together with golang.org/x/sys v0.30.0 and go4.org/netipx (both BSD-3) – verified by cross-compiling a throw-away prototype (dynamic session + app block rule). |
| WireGuard/wireguard-windows `tunnel/firewall` | Go, MIT | Reference design: a kill-switch built on a **dynamic** session, permits for its own process and the tunnel. Good to read, not a library. |
| ProtonVPN/win-app (`ProtonVPN.Service/Firewall`, `ProtonVPN.NetworkFilter`) | C#/C++, GPLv3 | Reference only (different language). Shows the real-world pattern CLUCKIFY must coexist with: own provider + sublayer, **dynamic session for the normal kill switch, permanent session for the "advanced" kill switch**, permit filters for its own processes, and re-creation of process permits after app updates change the executable path. |
| henrypp/simplewall | C, GPLv3 | Reference for per-app rule UX and rule persistence. |
| safing/portmaster | Go, GPLv3 | Uses its own kernel driver; reference for the later 0.4 driver phase only. |

Decision **AD-15**: use tailscale/wf, vendored at a pinned commit with its two BSD dependencies (recorded in THIRD_PARTY_NOTICES with hashes). This is the first deliberate exception to "standard library only"; it is confined to `cluckify-svc` and `cluckify-recover`, never linked into the portable Cluckify.exe.

## 2. How WFP decides – what it means for ProtonVPN and Windows Firewall
- Filters are evaluated per sublayer; across sublayers **"Block" overrides "Permit"** unless a permit is *hard* (its action right cleared). A plain filter block is a hard block by default.
- Consequences:
  - CLUCKIFY **permits can never weaken** ProtonVPN's kill switch or Windows Firewall blocks (they are evaluated in their own sublayers; their blocks win).
  - CLUCKIFY **blocks always take effect**, regardless of permits elsewhere.
  - **AD-16: CLUCKIFY never creates hard permits** (never clears the action right on a permit). A hard permit could silently override another firewall – that would be a silent bypass.
- CLUCKIFY does not modify Windows Firewall rules (no INetFwPolicy2); it adds its own provider/sublayer only.
- Risk to avoid: blocking the VPN itself. Per-app rules warn if the target is a known VPN client (ProtonVPN, WireGuard, OpenVPN); the system kill switch always permits the VPN processes and the tunnel interface (as ProtonVPN and WireGuard do).
- WFP app IDs are executable paths: an app update that moves its folder breaks the rule (ProtonVPN works around this). CLUCKIFY rules store the path, re-resolve after updates and report "rule target missing" in the audit instead of silently dropping protection.

## 3. Architecture

```
Cluckify.exe (GUI, unprivileged)          cluckify-svc.exe (Windows service, LocalSystem)
  portable proxy (unchanged)  ── named pipe ──▶  · WFP only (tailscale/wf): provider + sublayer "CLUCKIFY"
  shows state, asks approval    \\.\pipe\cluckify-svc · state journal (ProgramData, SYSTEM-owned)
                                 DACL + client checks · no network listeners, no DNS, no list parsing
cluckify-recover.exe (standalone, admin): list / dry-run / remove CLUCKIFY WFP objects – needs neither GUI nor service
```

### 3.1 Minimal privileged service
- Separate binary; installed only after an explicit opt-in (admin/UAC); uninstall removes the service and all CLUCKIFY WFP objects (with a confirmation that lists them).
- Does only: apply/remove WFP objects from a validated rule set, keep the journal, answer status queries, watch for process creation (CLUCKTREE). No proxy, no DNS, no downloads, no plugins, no scripting.
- Installed to a fixed path under Program Files (admin-writable only), so its identity and the GUI's can be checked.

### 3.2 Secure GUI ↔ service communication
- Named pipe with a DACL: SYSTEM and Administrators full; the interactive user who installed CLUCKIFY read/write; nobody else. `PIPE_REJECT_REMOTE_CLIENTS`.
- On each connection the service checks the client's process image path (must be the installed Cluckify.exe) and the user SID.
- Small, versioned, length-limited request format; every request is validated against the same rule schema the GUI uses; unknown fields are rejected.
- **Weakening requests** (unlock, remove protection, Strict → Safe, disable service) require an **elevated** client token (UAC prompt) plus a GUI confirmation; strengthening requests do not. Every change is logged locally with time, user and reason.

### 3.3 Protection against unauthorized rule changes – honest limits
- The journal (expected rule set) is SYSTEM-owned; users can read but not write it. The service compares the live WFP objects with the journal at start, periodically and after every change, and repairs or reports differences (audit: *expected filters present*).
- WFP objects get a security descriptor restricting modification to SYSTEM/Administrators.
- **Limit:** a process running as Administrator or SYSTEM can always change WFP state. CLUCKIFY can **detect and report** such changes, not prevent them. This is stated in the threat model and the UI.

## 4. Recovery policies (from APP_PROTECTION §5a) – implementation notes
- **Safe Recovery:** dynamic session owned by the service; restrictions vanish if the service dies. The GUI watchdog notices the lost pipe and warns immediately; the service writes an unclean-shutdown marker that produces a warning on next start; the audit shows *not protected* until acknowledged. **Never silent.**
- **Strict Lockdown:** persistent + boot-time filters for the protected apps only; they survive service crashes and reboots. The GUI offers *Restore protection* and *Unlock* (elevated, confirmed, logged).
- Default for protected apps: Strict Lockdown. The system-wide kill switch is a separate, explicit step (§7 step F).

## 5. Emergency recovery without CLUCKIFY running
1. **cluckify-recover.exe** – standalone, admin, no service/GUI needed: lists all objects under the CLUCKIFY provider GUID, dry-run by default, removes after confirmation, logs to a file next to it. It touches nothing outside the CLUCKIFY provider.
2. ~~Service disabled + reboot~~ – **tested on Windows 2026-12-17 and dropped.** With the provider linked to `CluckifyService`, `sc config … start= disabled` made BFE disable the provider and both *persistent* filters **immediately** (no reboot needed); boot-time filters stayed enabled but only act before BFE runs. The flag survived setting the service back to `auto` and a reboot; replacing the objects in one transaction (`canary strict`) cleared it. Consequence: a service start-type change (e.g. by a "tuning" tool) silently switched Strict Lockdown off at runtime. From alpha.7 the provider has **no service name**; Strict is unlocked only by `canary remove` or `cluckify-recover` (logged). The service's start check treats disabled filters as a problem and repairs them in one transaction.
3. Read-only inspection without CLUCKIFY: `netsh wfp show filters` lists active filters.
4. All three are tested before Strict Lockdown can be enabled by users.

## 6. CLUCKTREE – child processes must not gain extra network permissions

**What WFP can and cannot do (user mode):** at `ALE_AUTH_CONNECT` the filterable process attributes are the application ID (executable path), user, package/AppContainer and similar – **there is no parent-process or process-ID condition**. A child process is therefore judged by its *own* executable.

Consequences:
- Children that run the **same executable** (Chrome, Edge and Firefox helper processes) are covered by the app rule automatically.
- Children that run **another executable** (cmd.exe, powershell.exe, curl.exe, an updater) are **not** covered – a protected app "locked to the proxy" could otherwise reach the internet directly by starting one. This is the bypass CLUCKTREE addresses.

**0.3 design (user mode, best effort, stated as such):**
- CLUCKTREE **only inherits restrictions, never permissions** (AD-17). A descendant of a protected app never gets more than its ancestor unless the user approves it explicitly.
- The service watches process creation (ETW kernel-process events) for descendants of protected apps. For a descendant with a different executable it either (a) applies the parent's restriction to that executable, or (b) under LOCKDOWN blocks it until approved – shown on the Learning page as "child of X".
- Side effect that must be shown, not hidden: a WFP rule on `powershell.exe` applies to **every** PowerShell on the PC, not just the child. The user decides per executable.
- **Race window:** the first connection of a new child can happen before its filter is in place. The audit therefore reports CLUCKTREE as *best effort* in 0.3, and logs any child connection observed before its rule existed.
- **Exact per-process-tree enforcement needs a callout driver** (callouts see the process ID) → 0.4 with CLUCKROUTE.

## 7. Incremental rollout – each step a separate prerelease, tested on Windows, enabled only with explicit approval
| Step | Content | System effect |
|---|---|---|
| **A** ✅ 0.3.0-alpha.1 – confirmed on Windows 2026-12-17 | Service + pipe + read-only status: enumerate WFP providers/sublayers, detect ProtonVPN and Windows Firewall, show them; `cluckify-recover --list` | none |
| **B** 🧪 0.3.0-alpha.7 – recovery tests **passed on Windows 2026-12-17** (alpha.6); service-link fix verified in alpha.7; ✅ **stage B complete on Windows 2026-12-17** ([checklist](WFP_STAGE_B_TEST.md)) | **Canary only**: rules for a non-existent test executable under Safe and Strict; crash (`taskkill /f`), service stop/restart, reboot; emergency procedures 1–3 verified. BFE restart is not tested (it would also drop ProtonVPN's and Windows Firewall's runtime state). | none for real apps |
| **C** ✅ **stage C complete on Windows 2026-12-18** (0.3.0-alpha.8 → alpha.14; [checklist](WFP_STAGE_C_TEST.md)) | Per-app **block** for one user-chosen app, Safe Recovery (dynamic) | one app (max 4) |
| **D** ✅ **stage D complete on Windows 2026-12-18** (0.3.0-alpha.15 → alpha.17; [checklist](WFP_STAGE_D_TEST.md)) | **Strict Lockdown** for chosen apps (persistent + boot-time), unblock, emergency recovery, integrity check, notification policy | chosen apps (max 4), survive reboot |
| **E** ✅ **verified on Windows 2026-12-18** (0.3.0-alpha.24; 27/27 + restart 4/4 + ProtonVPN reconnect + 100× bind/unbind; limits in DEVELOPMENT_STATUS) ([checklist](WFP_STAGE_E_TEST.md)) | **Lock app to proxy** (only TCP to its CLUCKIFY port) + anti-bypass per app: direct internet, other ports, DNS 53/853, QUIC/UDP, IPv6, LAN, inbound; proxy-side identity check; file identity | chosen apps (max 4 rules) |
| **F** | CLUCKTREE (best effort) and, last, the opt-in **system-wide kill switch** (always permits VPN client + tunnel + CLUCKIFY) | system-wide only after explicit approval with auto-revert at enable time |

## 7a. Stage B implementation notes (0.3.0-alpha.5)
- **Canary:** `%ProgramFiles%\CLUCKIFY\canary\cluckify-canary-does-not-exist.exe` (protected folder; existence is checked before every apply and in every status). Block filters at ALE_AUTH_CONNECT v4/v6 with exactly one condition, ALE_APP_ID == canary; never hard; fixed GUID keys.
- **App ID:** `FwpmGetAppIdFromFileName0` needs an existing file, so the canary's ID (lower-case NT device path) is computed with `QueryDosDevice`. Before use, the method is checked against Windows' own result for `cluckify-svc.exe` on the same volume; a mismatch refuses the operation.
- **Safe Recovery:** provider + sublayer + 2 filters in the service's *dynamic* session, one transaction. On any service stop they vanish; the next start reports it (clean stop vs. crash via the journal's running marker) and **never re-applies silently**. The warning stays until acknowledged (`canary remove`). Audit: *not protected*.
- **Strict Lockdown:** persistent provider (service name `CluckifyService`) and sublayer, 2 persistent + 2 boot-time filters, one transaction (old CLUCKIFY objects are deleted in the same transaction). At start the service compares live filters with the journal and repairs missing ones in one transaction, logged and shown.
- **Journal** `%ProgramData%\CLUCKIFY\wfp-journal.json`: users read-only; SHA-256 over mode + app ID + expected filters; a corrupt or failed journal means *no automatic action* and an error in status/audit. The service re-reads it before every operation, so an emergency removal is never undone by a stale in-memory copy.
- **Writes** over the pipe only from an **elevated** client (token checked via `ImpersonateNamedPipeClient` at identification level, `RevertToSelf` failure stops the process). Requests carry no paths or rules, only the operation name.
- **Scope self-check** in every status: every CLUCKIFY filter must be a non-hard block on a connect layer with exactly the canary condition; otherwise *failed*.
- **`cluckify-recover --remove`:** dry run (`--dry-run`, changes nothing – not even the journal), confirmation by typing REMOVE (`--yes` for scripts). Order (alpha.6, after an independent review): (1) record the unlock in the journal **first** – if it cannot be written, move the journal aside (absent = no rules); if neither works, remove nothing; (2) delete only provider-owned objects (filters → sublayers → provider) in one transaction – on failure restore the previous journal; (3) full success only if the final journal note is written, the journal reads back as "no rules" and no CLUCKIFY objects remain (exit 0), otherwise exit 4. An interrupted recovery can therefore never lead to Strict rules being re-created. `cluckify-svc canary remove` uses the same procedure. Service and recovery tool share an admin-only lock file for every journal read-modify-write. Works with the service stopped, disabled or uninstalled.
- **No direct Safe ↔ Strict switching** (alpha.6): both use the same provider and keys, so a switch would have to drop the current policy before the new one exists. Until a safe transition is designed, the user removes the canary first; the current policy stays untouched by a refused switch. Strict → Strict is an atomic replace.
- **Open questions for the Windows test:** whether boot-time filters are enumerable while BFE runs, and what BFE does with persistent and boot-time filters when the provider's service is disabled (procedure 2).
- **Library:** the pinned tailscale/wf has the transaction syscalls but no wrapper; `Session.BeginTransaction/Commit/Abort` was copied unchanged from upstream commit a7e78b7 (same licence), see third_party/README.md.

## 7b. Stage C implementation notes (0.3.0-alpha.8)
- **Rules:** per program four non-hard block filters (ALE_AUTH_CONNECT and ALE_AUTH_RECV_ACCEPT, v4 and v6), only condition ALE_APP_ID (Windows' own `FwpmGetAppIdFromFileName0` – the file must exist). Deterministic name-based keys per app ID and layer. They live in the service's single dynamic session together with the Safe canary; each add/remove is one transaction.
- **Choice of program:** the only requests that carry data (a path). Validated: absolute drive path, `.exe`, no `..`, never CLUCKIFY's own programs or folder, never critical Windows programs under the Windows directory; must exist; max 4. Elevated clients only.
- **Journal:** the blocked programs are recorded (hash extended; stage-B journals keep their hash). A failed journal write rolls the block back. At service start, recorded programs are reported as *lost* (they had unrestricted access since the service ended) and never re-applied; the audit says *not protected* until acknowledged.
- **Mode rules:** no Strict canary while programs are blocked (its one-transaction replace would drop them) and no program blocks while the Strict canary is active.
- **Watchdog:** the GUI asks the service every 15 s; if the service is gone while programs were blocked, or it reports a loss, one notification and a persistent dashboard line.
- **Windows result (alpha.8, 2026-12-18):** direct connections of the blocked program were refused with ProtonVPN on and off. Connections to CLUCKIFY's own proxy over loopback were refused with the VPN off but **allowed with ProtonVPN connected** (most likely one of ProtonVPN's hard permits covers loopback; CLUCKIFY never changes them). The proxy then connected out on the program's behalf. Fix (alpha.9): the proxy reads the blocked programs from the service journal (users may read it) and refuses them before any rule, independent of WFP.
- **Audit honesty:** rule presence *verified* (enumerated); that traffic is really blocked is *assumed* – CLUCKIFY never starts the program to test it. Real enforcement is measured by the stage C checklist, including with ProtonVPN connected (hard permits could override the block).

## 7c. Stage D implementation notes (0.3.0-alpha.15)
- **Rules:** a Strict Lockdown block is six non-hard block filters with the program's app ID as the only condition: persistent ALE connect + accept for IPv4 and IPv6, and boot-time ALE connect for IPv4 and IPv6 (same pattern as the Strict canary verified in stage B). Keys are name-based and differ from the Safe keys. Filter name *CLUCKIFY program block (Strict Lockdown, stage D)*.
- **One policy at a time:** all program blocks use the journal's `appMode`; Safe and Strict never mix and there is no direct switching (the provider and sublayer are either dynamic or persistent). The Strict canary may coexist with Strict program blocks (both persistent) – the complete set is applied together.
- **Atomic set:** every Strict change (block, unblock, canary, repair) replaces all CLUCKIFY objects with the complete new persistent set in ONE WFP transaction (`ApplyStrictSet`); an empty set removes everything. Only CLUCKIFY-owned objects are deleted.
- **Write order (fails towards blocked):** block = journal first, then filters (failure restores the journal); unblock = filters first, then journal (failure re-applies the block). Start-up repair applies whatever the journal says.
- **Integrity:** at start and every 30 s the service compares the live filters with the journal's Strict set; missing or disabled filters are re-applied and recorded as `tamper` (critical warning, audit *not protected*, until acknowledged with `cluckify-svc ack` / the dashboard button). `cluckify-recover --tamper-test` deletes one Strict filter behind the service's back to verify this on Windows.
- **Emergency:** `cluckify-recover --remove` (service running or not) records the unlock first, so the block is never re-created; unchanged from stage B.
- **Journal hash:** Strict program blocks add the app mode to the hash (stage B/C journals keep theirs): editing a journal from Strict to Safe would otherwise turn a repair into a "lost" report.
- **GUI:** separate buttons for Safe and Strict blocks (Strict confirmation explains persistence); the watchdog distinguishes *Safe block ended* (lost protection) from *service not running – Windows still enforces the Strict block* (cannot be checked); integrity events and blocks not fully in place are critical warnings.
- **Notifications (AD-21):** categories info / blocked / security / critical, critical on by default and independent; old levels are translated with critical on; repeats grouped per key (1 min), pop-ups at least 4 s apart, critical first and never dropped; dashboard section *Uløste kritiske advarsler* with an acknowledge button.

## 7d. Stage E implementation notes (0.3.0-alpha.18) – application proxy enforcement
- **Model:** a *proxy binding* is a program rule of kind `proxy` with an endpoint (`127.0.0.1:PORT` or `[::1]:PORT`, loopback only – validated). It shares the journal, the 4-rule limit and the Safe/Strict policy with program blocks (one policy at a time).
- **WFP filters per binding:** blocks on ALE connect + accept, IPv4 + IPv6 (weight 1; TCP and UDP, so direct DNS, DoT, QUIC, LAN and other loopback ports are covered) and ONE soft permit (weight 10) with exactly four conditions – app ID, remote address, remote port, protocol TCP – on the connect layer of the endpoint's family. Strict adds boot-time connect blocks v4 + v6. Keys include the endpoint, so a re-bind never leaves an old permit.
- **Scope check (`canary.Scope`):** blocks must have exactly the app-ID condition of the canary or a chosen program; permits must belong to a recorded binding and allow exactly TCP to its endpoint – anything else (other port/address/protocol, extra or missing condition, hard permit, wrong layer or family, permit without binding) fails. Mutation-tested.
- **Proxy-side identity:** every CLUCKIFY port asks who connects (PID → image path) and refuses a program bound to another port (`program is bound to another CLUCKIFY endpoint`). Needed because a VPN's hard permits can open loopback (stage C measurement); WFP alone cannot guarantee it.
- **File identity:** SHA-256, size and mtime recorded at binding; the service checks at start and every 30 s (hashing only when size/mtime changed) and raises a critical integrity warning once if the file changed (the binding still applies to the path; re-bind to confirm).
- **No fallback:** a bound program that is not configured to use its port, or whose port is stopped or kill-switched, has no network access; the GUI shows a critical warning when a binding's port is not running.
- **Safe re-apply:** Safe rules that ended with the service are kept as `lostRules` and re-applied only on explicit request (`app reapply` / button), and only if the program file is unchanged.
- **Audit:** rules *verified* by enumeration; enforcement *verified* only by observation (Windows' TCP table: every established connection of the program goes to its endpoint), *failed* if any established connection goes elsewhere, *info* if nothing to observe; UDP, DNS through Windows' resolver and early boot stay *assumed*.
- **Not in stage E:** transparent redirection (CLUCKROUTE, 0.4), per-adapter VPN forcing, child processes with other executables (CLUCKTREE, stage F) – a program that starts another executable gives that one its own (unlocked) network access.

## 8. Test plan per step (on the user's Windows PC with ProtonVPN)
- Crash: kill the service mid-operation → Safe: rules gone + warning shown; Strict: rules still active.
- Service restart and BFE restart → journal comparison repairs/report.
- Reboot → Strict rules active before login (boot-time hand-over), audit records it.
- ProtonVPN standard and advanced kill switch on/off, VPN connect/disconnect, server change.
- Windows Firewall on/off; another firewall present.
- App update that changes the executable path.
- Recovery: tool, service-disabled reboot, netsh inspection.
- Repeated runs: any result that needed a retry is reported **unstable**.

## 8a. Requirements added 2026-12-17 (apply from stage B on)
- Verify **actual** enforcement alongside ProtonVPN, Windows Firewall and other security software (traffic tests, not only rule presence).
- Test **new and already established** TCP and UDP connections whenever a policy changes (WFP may re-authorise existing flows; this must be measured, not assumed).
- Reject remote pipe clients (done in stage A).
- Protect the privileged binaries and configuration from unauthorised modification (install ACL done in stage A; journal/state ACL in stage B).
- Atomic policy updates (one WFP transaction per change) with safe rollback to the previous journal state.
- Uninstall removes **only** CLUCKIFY's own WFP objects (provider GUID) – stage A refuses to uninstall while any exist.
- Never disable or modify existing third-party security policies (no deletion of foreign objects, no hard permits).

## 9. CLUCKAUDIT additions
Policy matches enforcement · expected filters present · crash/restart/reboot results with time of last test · no CLUCKIFY hard permits exist · protected-app targets present · CLUCKTREE coverage (best effort, children seen before their rule) · pipe ACL correct · recovery tool dry-run.
