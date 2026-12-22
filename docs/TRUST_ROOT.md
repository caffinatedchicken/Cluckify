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

---

# Part 2 – Complete key lifecycle and developer experience

Owner brief 2026-12-22 ("BAWK Release Forge – Complete Key Lifecycle &
Developer Experience"). Still design only: **no production keys until the
owner starts and approves the key ceremony.**

**GitHub builds. Release Forge verifies. The developer approves. BAWK trusts
only what can be verified.**

Three workflows, nothing else to learn:

- **First time:** Create Trust Root → Protect Keys → Backup → Test Recovery.
- **Every release:** Select project → Select release → Verify → Review → Unlock → Sign → Export.
- **Emergency:** Recovery Center → Select problem → Follow the guide.

## 9. Program structure – small signer, separate from everything else

| Part | Does | Never |
|---|---|---|
| `forge.exe` (GUI) | project profiles, reads candidates, hashes, compares, shows evidence, drafts the manifest, writes the export folder | holds a private key, runs a candidate or a build script, opens a network connection |
| `forge-sign.exe` (signer, a few hundred lines) | asks for the passphrase in its **own** window, signs exactly the manifest bytes it was given, shows a digest of what it signs | reads anything but the key file and the manifest, network, plugins |
| Independent build (section 12) | builds the commit in **Windows Sandbox** with no key folder mapped | sees keys |

Libraries: `aead.dev/minisign` (MIT) for keys and signatures;
**`filippo.io/age`** (BSD-3, passphrase mode = scrypt) for the encrypted
backup archives – a documented, widely used format, and no dependency on an
external archiver. Both need RESEARCH.md entries.

## 10. Key ceremony wizard (first-time setup)

Every step says in plain words what it does and marks things
**PUBLIC (fine to share)** or **SECRET (never share)**.

1. Explain the plan (root key vs release key) – nothing created yet.
2. Generate **root key** (minisign, own passphrase; generated passphrase
   offered: chicken words, ~100 bits; or the developer's own with a strength
   check).
3. Generate **release key** (minisign, a *different* passphrase).
4. Root signs the **release-key certificate** (serial 1, validity period).
5. Export PUBLIC files: root public key + fingerprint, certificate.
6. Create **two age archives**: root key backup, release key backup – each
   with its own backup passphrase (different from the key passphrases).
7. Point to the export folder for manual upload to Filen (no Filen API).
8. **Recovery test (required):** decrypt each archive in memory, load the
   key, sign a test message and verify it with the public key. Only a passed
   test marks "Recovery backup verified".
9. Print the **recovery sheet**: fingerprints, key ids, dates, where the
   backups were put, the recovery steps – and blank lines where the
   developer writes passphrases **by hand**. The printout never contains a
   secret.
10. **Remove the root private key** from the PC (its archive on Filen is the
    copy); the dashboard checks it is gone from the known paths.

Limits stated in the wizard: on SSDs and with cloud sync, "deleted" files
can survive in flash blocks, shadow copies or sync history – so the plain
root key is never written to disk at all (generated and archived in memory;
only the encrypted forms touch the disk). Go cannot guarantee secrets are
wiped from RAM (garbage collector, page file) – buffers are overwritten
after use as best effort, and that is what we claim.

## 11. Everyday release – what the review screen shows

Per candidate: app, version, seq, commit, every file with size and SHA-256,
build and test result, source verification, reproducible-build state,
signing key state, warnings. Labels are honest:

- From GitHub (*reported, not independently verified*): build ok, tests ok,
  run id.
- Verified by Forge: hashes match `candidate.json`; seq is higher than the
  last signed; commit exists in the local clone (if configured).
- Reproducible build state (section 12).

"Approve this artifact" is a separate tick from "Sign". Never signs because
CI was green. Output: `manifest.json`, `manifest.json.minisig`, and a short
`RELEASE-SIGNATURE.txt` for the release notes (fingerprint + how to verify).

Project profiles: CLUCKIFY, MANTRA, CluckingFiles, CLUCKBOX, CluckNS,
CluckingSleep, future apps – each with app id, expected file names, repo
path, reproducibility support and strict-policy switch.

## 12. Independent build verification (later milestone)

Run in **Windows Sandbox** (`.wsb`: the source checkout mapped read-only, an
output folder writable, no key folder mapped). Steps: check out the commit
→ verify module checksums (`go.sum` / the checksum database) → build with
the pinned toolchain → hash → compare.

States: Reproducible build verified · Build mismatch · Reproducibility
unsupported · Independent build not performed · Verification incomplete.
Strict policy per project: refuse to sign unless "verified".

Reproducibility per project (to be measured, *not assumed*):

| Project | Expectation |
|---|---|
| Go apps (CLUCKIFY, CluckingFiles, CluckNS, …) | Likely: `-trimpath`, same Go version, `CGO_ENABLED=0`, version set via `-ldflags -X`, no timestamps. Embedded resources (icon `.syso`) must be generated deterministically. Zip packaging needs fixed file times and order. |
| MANTRA (C/C++) | Harder: compilers embed timestamps and paths; MSVC has a deterministic-output switch (`/Brepro`), MinGW needs path/timestamp flags; the exact toolchain version must be pinned. Codex's side – start as "unsupported", work toward it. |

A match proves the artifact corresponds to the selected source and build
inputs – **not** that the source is safe.

## 13. Trust Root management screen

Root fingerprint · release keys with created/expires/revoked · certificates
· revocation list serial · minimum versions per app · recovery status.
Root operations (certify, revoke, minimum version) live on a separate
screen: "Bring the root key" → decrypt the age archive from Filen for this
one operation → it is wiped again afterwards. Designed so the key source
can later be a USB stick or a hardware key (the signer talks to a key
provider, not to a file path).

## 14. Recovery Center

Guided pages for: PC failure · Windows reinstall · lost release key ·
compromised release key · compromised GitHub account · lost Filen access ·
lost root key · compromised root key. Each page: what can be recovered,
what cannot, the steps (section 6 table). Two firm rules:
- A **compromised root cannot be trusted to authorise its own
  replacement** – a new root is announced out of band (fingerprint in each
  README, a pinned issue, the recovery sheet) and installations must be
  re-enrolled explicitly.
- No back door anywhere: everything depends on the passphrases on paper.

## 15. Security dashboard

Green only for things **tested**: Trust Root established (certificate
verifies against root) · Root key absent from the PC (checked paths) ·
Release key present and encrypted (file parses as encrypted minisign key)
· Recovery backup verified (date of last passed test) · last signed
release · active and revoked keys · warnings (key expires soon, no
recovery test for 6 months, root key file found on disk).

## 16. Responsibilities (unchanged)

Trust Root = publisher and release authenticity · Release Forge = local
signing and key lifecycle · CLUCKPAIR = enrollment · CLUCKTRUST =
authorization · CLUCKIFY = verified network protection · EggVault Link =
protected credentials · EggAgent = protected SSH · The Nest = backups ·
The Hatchery = recovery. Release Forge depends on none of them.

## 17. Roadmap mapping (replaces section 8 numbering)

6a design (this file) · 6b CI writes `candidate.json` · 6c Release Forge:
ceremony wizard + signer + everyday signing · 6d verification in apps and
CLUCKIFY · 6e Recovery Center + dashboard · 6f independent builds in Windows
Sandbox (Go projects first, MANTRA later).
