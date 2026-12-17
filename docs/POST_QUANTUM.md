# CLUCKQUANTUM – post-quantum cryptography (research)

_Status: research and planning only · 2026-12-17_

## 1. Standards
- **NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)** – final, August 2024. HQC (KEM) and Falcon (signatures) are in further standardisation. NIST IR 8547: quantum-vulnerable algorithms deprecated and removed from NIST standards by 2035.
- **RFC 10024** (Standards Track, August 2026): hybrid PQ/T key agreement for TLS 1.3. Groups: **X25519MLKEM768 (0x11EC, recommended)**, SecP256r1MLKEM768, SecP384r1MLKEM1024. Shares and secrets are concatenations of ML-KEM and ECDHE parts; secure as long as at least one component holds. Client share for X25519MLKEM768: 1216 bytes (larger ClientHello).

## 2. What CLUCKIFY does today (checked 2026-12-17)
- CLUCKIFY is built with **Go 1.24.7**. Go 1.24 enables X25519MLKEM768 in crypto/tls **by default when `CurvePreferences` is nil**.
- CLUCKDNS's DoH client uses `tls.Config{MinVersion: TLS1.2}` with no curve list → **offers X25519MLKEM768 first**. Tested locally: a default Go client offered `[X25519MLKEM768 X25519 P-256 P-384 P-521]`.
- **Negotiated group is not observable** with Go 1.24's `tls.ConnectionState` (no curve field) → today CLUCKIFY can say "offered", not "negotiated". Options: (a) a later Go release that exposes the negotiated group (to be verified before relying on it); (b) a dedicated audit handshake offering **only** X25519MLKEM768 – if it succeeds, the resolver supports it (verified).
- **Proxied traffic (browsers, apps):** CLUCKIFY relays TLS end to end and never terminates it, so it **cannot** add or verify PQ for that traffic. Chrome/Firefox negotiate their own key exchange with websites.
- **Upstream proxies:** SOCKS5/HTTP upstream connections are not TLS today → no PQ (and no encryption) on that hop; protection comes from the VPN/tunnel underneath.

## 3. Resolver support (as published)
| Resolver | PQ key agreement | Source / note |
|---|---|---|
| Cloudflare (1.1.1.1 DoH, Cloudflare edge) | Inbound TLS 1.3 to Cloudflare's edge: X25519MLKEM768 deployed | Cloudflare PQC product page; DoH endpoint to be verified by audit handshake |
| AdGuard DNS | X25519MLKEM768 on DoT/DoH/DoQ server-side since v2.19 (Dec 2025); AdGuard says most OSes lack native client support | AdGuard blog |
| Quad9 | No statement found | verify by audit handshake |
| Control D, others | Not researched | verify |

## 4. Policies per profile (proposal)
| Policy | Behaviour | Audit wording |
|---|---|---|
| **Standard** | Go default: offer hybrid first, fall back to classical if the resolver doesn't support it. (Note: with Go 1.24 this already prefers PQ.) | "PQ offered; negotiated: unknown/verified" |
| **Prefer Post-Quantum** | Same handshake + periodic audit handshake that proves resolver support; warns when the resolver is classical-only | "verified for DNS" or "resolver classical-only" |
| **Require Post-Quantum** | `CurvePreferences = [X25519MLKEM768]` for CLUCKDNS – handshake fails if not supported → **DNS fails closed**, no silent downgrade | "verified (only hybrid offered)" or "failed" |

Scope must always be stated: **"DNS connection uses hybrid PQ key exchange"** – never "your connection is quantum-resistant". Browser traffic, upstream proxy hops and the VPN tunnel are separate and shown separately (supported / negotiated / verified / unsupported / unknown).

## 5. Other areas
- **ODoH / ECH:** their HPKE suites are X25519-based → not PQ today.
- **VPN:** WireGuard's handshake is classical; PQ depends on the provider (e.g. a PQ pre-shared-key mechanism). CLUCKIFY can only report what the provider documents → *unknown effectiveness*.
- **Release integrity:** releases are verified with SHA-256 today. Go 1.24 has no ML-DSA package in the standard library (checked); signatures with ML-DSA/SLH-DSA would need an external tool or a later Go release → research. Hybrid approach: keep classical signature + add a PQ signature; never replace without a transition period.
- **Overhead:** larger ClientHello (~1.2 KB extra) – Go notes `tlsmlkem=0` for buggy servers that time out on large records. Expected cost per DoH connection is small because connections are reused; to be measured (handshake latency, failures per resolver).

## 6. Rules
No custom cryptography (Go stdlib only), no TLS interception, standard certificate validation unchanged, no silent downgrade in Require mode, every claim scoped to the connection it was measured on.

## 7. Next steps
1. CLUCKAUDIT: "DNS key exchange" check – audit handshake offering only X25519MLKEM768 to the configured DoH resolver (verified / classical-only / unknown).
2. Profile option Standard / Prefer / Require for CLUCKDNS.
3. Track Go releases for negotiated-group reporting and ML-DSA.
