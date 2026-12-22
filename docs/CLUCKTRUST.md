# CLUCKTRUST – pairing, trust root, proof, lockdown and audit

Status: **architecture notes only – no code.** Owner brainstorm 2026-12-22
(CLUCKLINK "Secure Application Pairing & Internal Zero Trust" plus "shared
BAWK security foundations"). Builds on CluckingFiles' `docs/CLUCKLINK.md`
(discovery) and this repo's `docs/EGGVAULT_LINK.md` (credential broker).
Not The Nest, not The Hatchery.

**Standalone by design. Connected by choice. Trusted by verification.**
**Pair once. Verify continuously. Trust nothing implicitly.**

Existing pieces this reuses (verified, code read): the SYSTEM service
`cluckify-svc` in an admin-only folder with a PID-checked pipe; elevated
`app-bind` (WFP binding of a program to an endpoint) with `IdentityChanged`;
the canary rule set; redirector detection (Proxifier, AdGuard, …);
`cluckify-recover.exe`; the CLUCKAUDIT self-test suite (verified/simulated/unstable/assumed).

## 1. Four separate questions

1. Is this application genuinely paired? (identity)
2. May it do this operation? (permission)
3. Is the required network protection enforced **right now**? (verification)
4. Is the resource inside its own permissions? (resource owner decides)

All must hold. Pairing answers only (1) and never shows green by itself.

## 2. Where trust can actually come from on Windows (threat-model core)

| Mechanism | Stops | Does not stop |
|---|---|---|
| Talking to `cluckify-svc` and checking the server runs as **SYSTEM** from `%ProgramFiles%\CLUCKIFY` (admin-only DACL) | any same-user process pretending to be the authority, pipe squatting | admin / kernel compromise |
| **UAC consent** for pairing (the service's elevated ops) | silent pairing by same-user malware | a user who clicks yes to everything |
| Client image path + hash/publisher signature | a copied or replaced program, other apps | injection into the genuine running app |
| Per-installation keys stored with DPAPI | – (readable by any same-user process) | same-user theft and impersonation |
| WFP binding | the bound app reaching anything but its endpoint, whether it cooperates or not | redirector drivers (Proxifier measured; AdGuard to measure), DNS via the shared DNS Client service |

**Conclusion (proposal):** the **authority is the SYSTEM service**, and
pairing uses **UAC**, not a pairing token. Per-installation key pairs and a
challenge-response (e.g. the Noise protocol framework) add little against
same-user attackers and are deferred until a real need appears (e.g. pairing
across machines). DPAPI, hashes and pipe ACLs are never presented as
protection against malicious same-user processes.

## 3. CLUCKPAIR – pairing flow (proposal)

1. Endpoint settings → "Assigned applications" → choose (MANTRA,
   CluckingFiles, …) → **Pair Application**.
2. UAC prompt → the service records: program path (in an admin-only folder,
   recommended), BAWK publisher signature or hash, endpoint **id**, policy
   (bound / vpn), permissions; applies the WFP binding.
3. The app learns its endpoint over CLUCKLINK by asking the service
   (server verified as SYSTEM). No keys or tokens typed into any app.
4. Status words: Not paired · Paired, awaiting verification · Paired and
   protected · Paired, authorization denied · Endpoint unavailable ·
   Application identity changed · Network protection lost · Authorization
   expired.
5. No silent switch to another endpoint or to direct access. Changing an
   endpoint's security settings invalidates leases and requires
   re-verification.

**Local proxy port hijacking:** if CLUCKIFY is not running, any program can
listen on 127.0.0.1:3687 and receive an app's traffic and logins. Every BAWK
app should check, before connecting, that the listening socket is owned by
the genuine Cluckify.exe (`GetExtendedTcpTable` owner PID → image path).
Cheap, and worth doing even without pairing.

## 4. BAWK Trust Root – release signing (proposal)

Detailed design, key storage, Release Forge and recovery playbook: **docs/TRUST_ROOT.md** (owner decision 2026-12-22: signing keys stay local, never in GitHub Actions).


- **Ed25519** signatures (Go standard library `crypto/ed25519`; compatible
  tooling: minisign). No custom crypto.
- **Offline root key** (generated once, kept on paper/USB, never on a
  connected machine) signs **operational release keys** with validity
  periods. Root public key ships in every BAWK app.
- Each release publishes a signed **manifest**: app id, version, build
  number, SHA-256 of every shipped file, minimum safe version.
- Verification before accepting an update or a pairing identity: manifest
  signature → key chain to root → file hashes → **version ≥ last accepted**
  (no silent downgrade) → not on the revocation list.
- Rotation/revocation: a root-signed revocation list in the repo; a new
  operational key signed by the root. Losing the root key = documented
  re-keying with a warning in every app.
- Effect: pairing can trust "MANTRA signed by the BAWK publisher" instead of
  one exact hash → no re-approval on every update. **A valid signature
  never grants permissions**; pairing and authorization stay per app.
- Distinct from Windows Authenticode (not used – no certificate) and from
  runtime process authentication (section 2).
- Decided: the release key lives locally; CI only builds unsigned candidates.

## 5. CLUCKTEST – "Prove it" (extends the canary and CLUCKAUDIT)

CLUCKAUDIT already is CLUCKIFY's self-test suite with the words *verified / simulated / unstable / assumed / not protected / failed* (retries never hide instability). CLUCKTEST is new **test cases inside CLUCKAUDIT**, not a new tool:


- Per pairing/endpoint: a short-lived test program is placed under the
  **same WFP policy** as the protected app (same filters, its own path),
  then tries: direct TCP, direct UDP, IPv6, direct DNS (UDP/TCP 53, DoT 853),
  a connection to the endpoint (must work), and – if present – paths through
  known redirectors.
- Result per check: blocked ✅ / passed ❌ / not tested (and why). Coverage
  and limits printed with the result. **A pass is evidence for the tested
  cases, not proof against every bypass.**
- Compatibility matrix to measure on the owner's PC: AdGuard on/off,
  Proxifier on/off, ProtonVPN on/off.
- Restoring after CLUCKDOWN and first-time "Paired and protected" both
  require a fresh CLUCKTEST.

## 6. CLUCKDOWN – emergency lockdown

One action (button + optional hotkey, with confirmation): lock the Master
EggVault, revoke all leases, disable EggAgent signing, apply blocks to all
paired programs. Configuration, credentials and audit logs are kept.
Leaving lockdown: explicit user action + fresh CLUCKTEST. Implemented with
existing elevated block operations – no new service.

## 7. Trust log (name clash fixed)

The brief called this CLUCKAUDIT, but that name is taken by the self-test suite. Proposal: a **trust log** next to the existing connection log, with the same retention and privacy settings. Human-readable local events for: pairing/unpairing, identity changes,
signature checks, lease grant/renew/revoke with reason, credential access
(which credential id, never its value), signing operations, CLUCKTEST
results, CLUCKDOWN. Retention and "omit destinations" privacy setting, like
the existing connection log. Never secrets, keys or tokens.

## 8. Emergency recovery – extend `cluckify-recover.exe`

Local, elevated, explicit: remove all pairings and leases, leave
CLUCKDOWN, return all apps to standalone, restore admin control of CLUCKIFY
rules. It **never** opens encrypted vaults or eggs – those still need their
passphrase. Recovery is a way back to control, not an authentication bypass.

## 9. Stages (into the roadmap, after 0.3.0 stable)

1. This threat model + protocol notes (done when owner has read them).
2. CLUCKLINK discovery via the service (read-only) + port-owner check in apps.
3. UAC pairing + endpoint id assignment (reuses `app-bind`).
4. CLUCKTEST per pairing (extends canary).
5. Leases + event revocation; CLUCKDOWN.
6. BAWK Trust Root (signing in releases; verification in pairing/updates).
7. EggVault Link broker (docs/EGGVAULT_LINK.md).
8. EggAgent (broker-held SSH keys, signing under the same gate).
9. Optional CLUCKBOX integration.

Each stage: CLUCKIFY + one app first, negative tests (impersonation, replay,
expired lease, unauthorized resource, port hijack, protection loss), and
simulated vs Windows-verified kept apart.
