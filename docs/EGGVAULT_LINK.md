# EggVault Link – shared live authentication, gated by CLUCKIFY

Status: **research and design only – no code.** Owner briefs (2026-12-22):
"EggVault Link – Shared Live Authentication" and "Mandatory CLUCKIFY Network
Authorization for Linked Vault Access". Not The Nest (backups) and not The
Hatchery (installation/disaster recovery).

Principles from the owner: **Unlock once. Authorize individually. Keep every
application independently usable.** – and – **No verified protection, no
linked credentials.**

Labels: *verified (code read)* = seen in this repository; *assumption* = to
be measured on Windows; *proposal* = design.

## 1. What CLUCKIFY can actually measure today (verified, code read)

| Requirement from the brief | Source in CLUCKIFY | Measurable now? |
|---|---|---|
| Endpoint running | `gateway.Status.Running` in Cluckify.exe | Yes – but only inside Cluckify.exe (no IPC yet → CLUCKLINK) |
| Kill switch armed / tripped, adapter | `gateway.Status.KillSwitch / Tripped / KSAdapter` | Yes, same limitation |
| Encrypted DNS for names the proxy resolves | `gateway.Status.EncryptedDNS` (DoH without plaintext fallback, or remote DNS via upstream) | Yes, same limitation |
| DenyDirect / default deny | `gateway.Status.DenyDirect / DefaultDeny` | Yes, same limitation |
| App assigned to an endpoint **and enforced** | service `status` → `Canary.Apps[]` with `Kind:"proxy"`, `Endpoint`, `Expected` vs `Present`/`Disabled` filters, `IdentityChanged` | **Yes, over the existing service pipe** – this is real WFP enforcement, not a proxy setting |
| Direct bypass prevented | WFP binding above **plus** no active redirector | Partly – see 2.1 |
| VPN binding of the endpoint | profile `BindAdapter` + kill switch | Configured + kill-switch state; not a packet-level proof |
| Verification is current | service status has `Time`; gateway state is live | Yes, with leases (section 4) |

## 2. Honest limits found during research

### 2.1 Network drivers that redirect traffic (verified, measured 2026-12-18)
With **Proxifier** running, a program locked to a CLUCKIFY port still reached
the internet directly – its driver took the connection before CLUCKIFY's
WFP rules. CLUCKIFY detects such software (`knownRedirectors`: proxifier,
windivert, **adguard**, IDM, netfilter, netlimiter, glasswire) and reports it
when it is running. **Consequence:** while one of these runs, "direct bypass
prevented" is *not verified*, and under the owner's rule linked credentials
must be refused with the reason "Network enforcement not verifiable
(AdGuard/… active)". The owner uses AdGuard – this will matter on day one.
Whether AdGuard's driver bypasses CLUCKIFY like Proxifier did is an
*assumption* until measured.

### 2.2 DNS lookups are not made by the app itself
On Windows, ordinary name lookups go through the DNS Client service
(svchost), not the app's own process. A WFP rule on the app therefore cannot
stop a **local DNS leak of the host name**; only the app asking the proxy to
resolve (SOCKS5 with host names / HTTP CONNECT host) avoids it. CLUCKIFY can
verify that *its* resolution is encrypted, not how the app behaves. Linked
apps must declare "remote DNS only", and that is a property of the app's
code, to be tested per app – not something the gate can measure.

### 2.3 Application identity without code signing
BAWK apps are not Authenticode-signed. Identity = verified client process
(`GetNamedPipeClientProcessId` → full image path, same user/session) + the
file's SHA-256 recorded at approval + the WFP binding for that same path.
A changed file (update) = re-approval (CLUCKIFY already reports
`IdentityChanged`). **Limit:** a program in a user-writable folder can be
replaced or injected into by malware running as the same user. Recommend
installing linked apps where only administrators can write (e.g. Program
Files). Admins and SYSTEM are out of scope – they can read memory anyway.

### 2.4 Delivered secrets cannot be recalled
A password handed to an app lives in that app's memory. Revocation stops
*new* requests and tells the app to drop its cache; it cannot erase what a
misbehaving app kept. What stays effective is the **WFP binding**: with the
endpoint down, the bound app's packets have nowhere to go and there is no
direct fallback. Network enforcement is independent of the vault, as the
brief requires. SSH via a broker that *signs* (agent model) avoids handing
out private keys at all – the preferred form for keys.

### 2.5 CluckingFiles today
Its SSH buttons start Windows' `ssh.exe`, which cannot use a proxy, so it
cannot be WFP-bound to an endpoint (it would be blocked). Linked SSH
credentials for CluckingFiles therefore wait for CLUCKTERM (its own,
proxy-aware SSH client, M5).

## 3. Architecture (proposal)

```
 MANTRA / CluckingFiles / …      (client, own local EggVault, standalone OK)
        │  \\.\pipe\eggvault-link-<SID>   (current user only)
        ▼
 EggVault broker  ──────────────►  cluckify-svc  (pipe: WFP binding, redirectors)
 (separate user-session process,  ──►  Cluckify.exe (CLUCKLINK: endpoint live state)
  started and managed by CLUCKIFY,
  NOT the privileged service, NOT the proxy engine)
```

- **Broker = its own small process** (`cluckify-vault.exe`), in the user's
  session. The networking engine and the privileged service never see a
  secret. The broker never listens on a network port.
- Master EggVault file: Argon2id-derived key + AES-256-GCM, unlocked by the
  master passphrase; key material only in the broker's memory while
  unlocked. Standard primitives only.
- The service pipe already exists and is PID-verified by clients; CLUCKLINK
  (proposed in CluckingFiles' docs/CLUCKLINK.md) provides endpoint state.

## 4. The gate: authorization decision + leases (proposal)

A request `{"v":1,"op":"get","credential":"mantra/ampache-main"}` is granted
only if **all** hold, checked at request time:

1. Master vault unlocked.
2. Client identity verified (2.3) and matches an approved app.
3. That app is permitted this credential (per-app, per-credential; unknown
   apps get nothing; MANTRA cannot ask for SSH entries).
4. The credential's **network policy** is met (below).

Credential network policy (chosen per credential by the user):

| Policy | Requires |
|---|---|
| `none` | 1–3 only (e.g. a read-only music account the owner accepts that way) |
| `bound` (default for linked) | app WFP-bound to the approved endpoint id, all expected filters present and enabled, `IdentityChanged` false, endpoint running, no active redirector |
| `vpn` | `bound` + kill switch enabled, not tripped, adapter up, encrypted DNS true |

A grant is a **lease**: `{app, credential, endpoint id, policy hash,
expires}` – 60 s, renewed while conditions hold. The broker re-checks on
every renewal and immediately on events: service stopped, endpoint stopped,
kill switch tripped, binding filters missing, identity changed, Windows
locked, master lock, inactivity timeout. On any failure: lease revoked, new
requests refused, client told `{"event":"revoked","reason":…}` so it can
drop cached secrets. No silent fallback to the app's standalone vault when
the app is configured as *Linked (protected)* – switching back to
standalone is an explicit user action.

Refusal reasons shown to the user (exact words in DA/EN): Authorized and
protected · Master vault locked · Application not authorized · Proxy
unavailable · Network enforcement missing · Network enforcement not
verifiable (redirector active) · VPN disconnected · Verification expired ·
Application changed – approve again.

## 5. Modes, sync, lock (proposal, from the brief)

- **Standalone / Linked / Master-only** per app (and per credential for
  Master-only). Master-only + broker unavailable = refused.
- Sync only on explicit user action, per credential: id, version, owner,
  direction chosen by the user, conflicts shown, never older-over-newer,
  deletions explicit.
- Master Lock: unlock/lock, lock all, inactivity timeout, lock on Windows
  lock (WTS session notification), optional on sleep, revoke per app, extra
  approval for chosen credentials. **Locking stops new requests; it does not
  by itself end existing connections** – that is network enforcement's job.

## 6. Proof of concept (when approved, after 0.3.0 stable)

CLUCKIFY broker + **one** linked app. MANTRA is the natural first client
(already WFP-bindable, has EggVault) but its side is Codex's work; a tiny
test client in this repo can prove the gate first. Tests: standalone without
CLUCKIFY · shared unlock · unauthorized app · wrong credential · locked ·
revoke · endpoint stopped mid-lease · kill switch tripped · redirector
running · app updated (identity changed) · broker crash · service stopped.
Simulated vs Windows-verified kept apart in DEVELOPMENT_STATUS.

## 7. Open decisions for the owner

1. Broker as a separate `cluckify-vault.exe` (recommended) vs inside
   Cluckify.exe.
2. Default network policy for linked credentials: `bound` (recommended).
3. AdGuard: accept that linked credentials are refused while it runs, or
   measure first whether it actually bypasses CLUCKIFY like Proxifier.
