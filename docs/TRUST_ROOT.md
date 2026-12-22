# BAWK Trust Root – local signing, keys and Release Forge

Status: **design only – no keys generated, no code.** Owner brief
2026-12-22 ("BAWK Trust Root – Local Signing & Secure Key Management").
Part of docs/CLUCKTRUST.md §4.

**GitHub builds. The developer approves. BAWK verifies.**

## 1. Building blocks (researched 2026-12-22)

- **minisign** format: Ed25519 over a BLAKE2b-512 hash of the file
  (pre-hashed, the default); a **trusted comment** that is covered by a
  second signature and cannot be changed without the secret key; secret
  keys encrypted with scrypt at "sensitive" limits; an 8-byte key id in
  public key, secret key and signature. A Windows build of the reference
  tool exists. (minisign documentation.)
- **aead.dev/minisign** – Go implementation that reads public keys and
  signatures like minisign 2.0, MIT licence (GPLv3-compatible), Windows
  binaries; latest v0.4.0 (Dec 2026). Candidate library for Release Forge
  and for verification inside BAWK apps. Needs RESEARCH.md entries in each
  repo that adopts it.
- No custom cryptography: the key chain and the manifest are plain files
  signed with minisign; only their **content** is BAWK's design.

## 2. Key hierarchy

| Key | Used for | Never used for | Lives |
|---|---|---|---|
| **BAWK Root Key** | signing release-key certificates, revocation lists | releases | encrypted archive on Filen + offline copy later (USB) |
| **Release Signing Key** (one at a time, rotatable) | signing release manifests | certifying keys | local, encrypted, outside synced and AI-accessible folders; encrypted backup on Filen |

- minisign has no key chains, so BAWK adds one: a **key certificate**
  (`release-key-N.cert.json`: release public key, key id, serial, valid
  from/until) signed by the root key. Apps ship only the **root public key**.
- Verification chain: root public key → key certificate → manifest
  signature → file hashes.

## 3. Storage now (no USB) – rules

- Root secret key: a minisign key file (its own scrypt passphrase) **inside a
  separately encrypted archive** (e.g. 7-Zip AES-256, a *different*
  passphrase) → uploaded to Filen → the local copy deleted after setup.
  Filen's own encryption is an extra layer, not the protection.
  Cloud storage is **not** offline storage.
- Release secret key: minisign key file with a strong passphrase in a
  folder like `%USERPROFILE%\BAWK-keys\` – **not** in a repo, a sync folder,
  or any folder Claude or Codex works in. Encrypted backup archive on Filen.
- Passphrases: on paper (two copies, different places). Not in EggVault –
  the trust root must not depend on a BAWK app that it protects.
- Never in: GitHub repos, Actions secrets, build scripts, binaries, logs,
  AI conversations, AI-accessible directories. **Neither Claude nor Codex
  ever needs a private key or its passphrase.**
- Later: move the root archive to an offline USB stick, keep Filen as the
  second copy.

## 4. Release manifest (v1)

```json
{ "format": "bawk-manifest/1",
  "publisher": "BAWK Collective (caffinatedchicken)",
  "app": "cluckingfiles", "version": "0.1.0-alpha.23",
  "seq": 23,
  "commit": "<git sha>", "build": "<Actions run id>",
  "keyId": "<release key id>",
  "minVersionSeq": 20,
  "files": [ { "name": "CluckingFiles.exe", "sha256": "…" } ] }
```

Signed as `manifest.json.minisig`; the trusted comment repeats
`app version seq` so even a tool that only shows the comment shows the
truth.

**Rollback protection:** `seq` grows with every release. Apps and
CLUCKIFY remember the highest accepted `seq` per app and refuse lower ones
(downgrade = explicit user action with a warning). `minVersionSeq` marks
releases that must no longer be installed. **Revocation list**
(`trust-revocations.json`, root-signed) has its own growing serial; a lower
serial than already seen is refused.
*Limit:* a same-user attacker can reset an app's own "highest seen" store;
CLUCKIFY keeps its copy in the service's admin-only data folder. An
attacker who withholds a newer revocation list cannot be detected offline
("freeze") – said plainly.

## 5. BAWK Release Forge (standalone tool, proposal)

Workflow: **Select release → Review → Unlock key → Sign → Publish.**

1. GitHub Actions builds and tests and uploads an **unsigned candidate**
   with `candidate.json` (app, version, seq, commit, run id, test result,
   file hashes). CI never sees a key.
2. Owner downloads the candidate (manual; Forge needs no network).
3. Forge recomputes every SHA-256, compares with `candidate.json`, shows
   app, version, commit, hashes, test result. Any mismatch = no signing.
4. Owner unlocks the release key (passphrase), ticks "I approve this
   artifact", signs.
5. Forge writes `manifest.json` + `manifest.json.minisig`; owner uploads
   them to the release (`gh release upload` or the web page).
6. Forge states on screen: *signing approves this artifact; it does not
   prove the source code or the build environment are safe.*

Also in Forge (rare, root-key operations, separate screen): create a
release key, certify it with the root key, rotate, revoke, export encrypted
backups. No telemetry, no account, no network, no Filen integration.

## 6. Recovery playbook

| Event | Do |
|---|---|
| PC lost or broken | Restore release-key archive from Filen + passphrase from paper; continue. If the PC may be in someone's hands: treat as compromised (next row). |
| Release key lost | Root key certifies a new release key (serial+1); old one simply expires. |
| Release key compromised | Root signs a revocation of its key id and certifies a new key; re-sign current releases; announce in READMEs. Apps refuse anything signed by the revoked key. |
| GitHub account compromised | Keys are not there – attacker can publish **unsigned** or wrongly signed files, which apps refuse. Recover the account, check releases against your own signed manifests. |
| Filen access lost | Local keys keep working; make new encrypted backups elsewhere as soon as possible. |
| Root key compromised | No safe automatic path: a **new trust root** – new root public key shipped in new app releases, users told to verify it out of band (e.g. fingerprint in README and a pinned GitHub issue). |
| Root key and all copies lost | Same as above: a new trust root. There is no recovery back door. |

## 7. Later

- **Reproducible builds:** Go builds can be bit-for-bit repeatable
  (`-trimpath`, fixed toolchain, no cgo, `-buildvcs` stable). Forge could
  rebuild the commit locally and require identical hashes before signing –
  independent build verification, so a compromised CI cannot slip in a
  different binary.
- Moving the root key to offline USB.

## 8. Roadmap mapping (CLUCKTRUST stage 6)

6a this document · 6b CI writes `candidate.json` (no signing) · 6c Release
Forge · 6d verification in CLUCKIFY and apps (updates, pairing by publisher)
· 6e reproducible-build check in Forge. A valid signature **never** grants
pairing, EggVault access, EggAgent signing, network authorization or
Windows privileges.
