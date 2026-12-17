# CLUCKOBSCURA – evidence-based traffic-analysis protection (research)

_Status: research and planning only · 2026-12-17 · nothing in this document is implemented unless marked ✅_

Goal: **measurable** reduction of network-metadata exposure, protocol fingerprinting and statistical traffic analysis. Not invisibility, not "DPI immunity", not anonymity. Every claim CLUCKIFY makes about this must be backed by a reproducible measurement.

---

## 1. What an observer can see today (with CLUCKIFY 0.2.x)

| Observer position | Sees | Already reduced by CLUCKIFY |
|---|---|---|
| Local network / ISP, no VPN | Destination IPs, TLS SNI (unless ECH), packet sizes/timing per site, DNS (if plaintext) | ✅ DNS can be encrypted (CLUCKDNS DoH, fail-closed); ✅ DoH queries padded to 128-byte blocks |
| Local network / ISP, with VPN | That a VPN is used (protocol fingerprint), VPN server IP, volume/timing of the tunnel | Nothing – CLUCKIFY does not change the VPN tunnel |
| VPN provider / exit | Same as ISP without VPN | Nothing beyond DoH and blocklists |
| DoH resolver | Every queried name + client (or VPN exit) IP | Choice of resolver only |

## 2. Research findings

### 2.1 DNS metadata
- **Padding (RFC 8467)** – experimental. Clients should pad queries to multiples of 128 octets; servers answering padded queries pad responses to multiples of 468 octets. The RFC itself says padding does **not** hide timing or the number of query/response pairs, and encrypted DNS may still be recognisable as DNS. ✅ CLUCKDNS already pads queries to 128-byte blocks (EDNS option 12); response padding is the resolver's job.
- **Oblivious DoH (RFC 9230)** – experimental. A proxy sees the client IP but not the query; the target resolver sees the query but not the client. Privacy holds only if proxy and target **do not collude**. Its mandatory HPKE suite is X25519-based (not post-quantum – see POST_QUANTUM.md). Requires a third-party proxy + an ODoH target: **needs cooperating remote endpoints**; there is no widely run public ODoH relay list that CLUCKIFY could rely on without trusting a new party.
- *"Toward Practical Defense Against Traffic Analysis Attacks on Encrypted DNS Traffic"* (Computers & Security, 2022) – **abstract and introduction read** (supplied by the user, 2026-12-17); method details and overhead numbers not yet read.
  - Attack: machine-learning classifiers on encrypted DoH use query/response lengths, counts and timing. **With RFC 8467 padding alone, attackers still reached over 95 % accuracy** (200 websites, Cloudflare and Google resolvers, 150+ features).
  - Defence: **client-side only**, as a local proxy, no protocol changes: (1) compression-aware padding, (2) fake query injection, (3) random delays of queries. Accuracy dropped to **7–9 %**; the authors call the overhead "reasonable" – the actual latency/bandwidth figures still have to be taken from the full text.
  - **Relevance:** this is the one measure in this document that CLUCKIFY could implement **alone**, because CLUCKDNS already is a local DoH client. Open questions before building: added page-load delay from delayed queries; extra load on the resolver from fake queries (and which names to use – must not leak or look like real user interest); effect when DoH already runs inside the VPN tunnel (then the ISP sees only the tunnel, and the remaining observers are the VPN exit and the resolver – the resolver sees the real queries anyway); it only covers names CLUCKIFY resolves (browsers with their own DoH, or apps using `socks5` instead of `socks5h`, are not covered).
  - Verification would follow §5: reproduce a DoH classifier on own traces, defended vs. undefended, report accuracy together with delay and bandwidth.

### 2.2 Encrypted Client Hello (RFC 9849, Standards Track, March 2026)
- Hides the real SNI and ALPN inside an encrypted inner ClientHello; the outer hello carries the provider's public name. Server IP and the provider stay visible; without encrypted DNS the target can still leak via DNS.
- **Needs server support** (ECHConfig published via HTTPS/SVCB DNS records) – it is a browser ↔ website matter. CLUCKIFY relays HTTPS end to end and must not touch TLS (no interception), so it **cannot add ECH to browser traffic**. What it can do: resolve HTTPS/SVCB records via encrypted DNS so the browser can use ECH, and report (not fake) ECH availability. Go's crypto/tls server supports ECH since 1.24; relevant only if CLUCKIFY ever runs its own TLS endpoint.

### 2.3 Traffic padding and timing – Maybenot / DAITA
- **Maybenot**: framework that runs state machines triggering cover traffic and delays to hide patterns in encrypted traffic (TLS, QUIC, WireGuard, Tor). Written in **Rust**, dual **MIT / Apache-2.0** (GPLv3-compatible), C FFI via `maybenot-ffi`; **no Go bindings**. Descends from Tor's Circuit Padding Framework.
- **Mullvad DAITA** is built on Maybenot: random background packets, fake packets in both directions, constant packet sizes – **only between the Mullvad app and selected Mullvad servers**. Mullvad itself uses hedged wording ("harder", not impossible).
- **Ephemeral defenses (Pulls, Korhonen, Witwer, Carlsson – PoPETs 2026(1), 426–449; full text read 2026-12-17):** random Maybenot machines derived from seeds, searched in a simulator against bandwidth/delay constraints, and used **once per connection**, so an attacker cannot train on the exact defence in use. This is the technology behind Mullvad DAITA (opt-in, about one year in production with thousands of daily users; the WireGuard integration also pads every tunnel packet to MTU). Findings that matter for CLUCKIFY:
  - Maybenot runs **on both the client and a (relay/VPN) server**; VPN servers hand the defence to the client at connect time. → **not possible client-only.**
  - Threat model: local passive observer of packet sizes and timing; **closed-world, simulated** evaluation (BigEnough Tor dataset). The authors say real-world efficacy is debated and "sterile lab tuning of defenses generalizes poorly".
  - **Padding-only defences are close to useless against strong, adaptive attackers:** with unlimited training, Laserbeak reached about the same accuracy against padding-only defences as against undefended traffic (≈96–97 %); ephemeral padding reduced it by only 3–4 points.
  - **Blocking (padding + delay) defences still help, at a real cost:** ephemeral blocking: Laserbeak− 78 % (vs. 97 % undefended) with ~98 % bandwidth and ~68 % delay overhead; Tamaraw: 45–51 % with ~129 % bandwidth and ~73 % delay. With a simulated network bottleneck, delays grow much further.
  - Video fingerprinting: ephemeral blocking cut vRF accuracy from 100 % to 25 % (default dataset) at ~134 % bandwidth and ~75 % delay.
  - Side effect noted by the authors: the WireGuard modifications likely make **censorship easier** (the tunnel becomes more recognisable).
  - Defences tightly tuned to one dataset deal poorly with other traffic; ephemeral defences generalise better.
  - Code: Rust crates `maybenot-cli`, `maybenot-gen`, `maybenot-machines` (MIT/Apache-2.0).
- **WFDefProxy** (Gong, Zhang, Zhang, Wang – arXiv 2111.12629 / IEEE TIFS 2024; full text read 2026-12-17): the first **real-network** implementation of FRONT, Tamaraw and Random-WT, built on obfs4proxy (a Go pluggable transport) between a Tor client and a **cooperating, trusted bridge** that adds/removes dummy packets. Tranco top-100 monitored sites, 90,000 unmonitored, 100,000 traces per dataset; attacks kFP, CUMUL, DF, Var-CNN (30 epochs).
  | Defence | Data / time overhead (open world) | Best attack (DF), open world |
  |---|---|---|
  | none | – | TPR 98 %, precision 95 % |
  | Tamaraw (constant rate) | 179 % / 21 % | TPR 6 %, precision 12 % |
  | FRONT (random padding) | 75 % / 0 % | TPR 43 %, precision 57 % |
  | Random-WT (half-duplex + fake bursts) | 88 % / 23 % | TPR 83 %, precision 75 % – ineffective |
  - Closed world: DF accuracy 98 % undefended → 17 % Tamaraw (142 % data, 30 % time) → 63 % FRONT (68 % / 2 %) → 92 % Random-WT.
  - **Simulation ≠ reality:** FRONT cost 23 % more data in the real implementation than in simulation; Tamaraw 28–45 % *less*; simulated time overheads for Tamaraw in earlier work (51–242 %) were far too high. The authors conclude that defences must ultimately be evaluated as real implementations.
  - Practical issue: a network-layer defence does not know when a page load ends → "soft stop" after ~1 s without real packets, plus signalling between client and proxy.
  - The bridge must be trusted (it sees the defended traffic); the authors note it could itself be the attacker.
  - **Reading together with PoPETs 2026:** WFDefProxy's attacks trained for 30 epochs; with unlimited training (PoPETs 2026) FRONT-style padding-only defences no longer helped (≈96 % accuracy). Only regularising/blocking defences such as Tamaraw held up in both studies – at roughly +130–180 % data.

**Key consequence:** padding/cover traffic only works **inside an encrypted tunnel whose other end cooperates** (drops dummy packets, pads its own direction). A client-only proxy that sends extra bytes to a normal website does not hide the site's response pattern and may break connections.

### 2.4 Protocol fingerprinting of VPNs
- *OpenVPN is Open to VPN Fingerprinting* (USENIX Security 2022): byte pattern, packet size and server-response fingerprints + active probing identified over 85 % of OpenVPN flows at an ISP with negligible false positives, and 34 of 41 "obfuscated" configurations. CLUCKIFY cannot change the user's VPN protocol; it can only **inform** (e.g. "OpenVPN-type tunnels are identifiable by DPI") and recommend obfuscation that the VPN provider documents.

## 3. Client-only vs. cooperating endpoint

| Measure | Where it runs | Possible in CLUCKIFY? |
|---|---|---|
| DoH + query padding | Client (resolver must pad responses) | ✅ done |
| Resolver choice / rotation | Client | yes (user-mode) |
| HTTPS/SVCB lookup for ECH | Client (site must support ECH) | research |
| ODoH | Client + proxy + target | only with a trusted, non-colluding proxy/target pair |
| Cover traffic / packet padding / timing | **Both tunnel ends** | only together with a cooperating transport (e.g. a VPN that supports Maybenot/DAITA, or own server) |
| Hiding VPN protocol fingerprints | VPN client and server | no – VPN provider's job |

## 4. Integration options for padding/timing (if ever built)
1. **Use what exists:** recommend/verify a VPN that already ships DAITA-style defences; CLUCKAUDIT reports "provided by VPN – not verified by CLUCKIFY" unless measurable.
2. **Own tunnel:** a CLUCKIFY client ↔ user-run server transport (e.g. over QUIC/TLS with Go stdlib) with Maybenot via its C FFI → requires cgo (today CLUCKIFY is pure Go, cross-compiled without cgo), a Rust toolchain for the DLL and a server the user operates. Large effort; only worthwhile with lab results.
3. **Port Maybenot's machine semantics to Go:** licence allows it (MIT/Apache-2.0); risk of subtle divergence → must be validated with Maybenot's own simulator traces.

## 5. Verification plan (required before any claim)
- **Lab only, authorised traffic:** own machines, own VPN/test server, public datasets; no third-party traffic capture.
- **Classifiers:** reproduce published attacks (e.g. deep-learning website-fingerprinting models used in the Maybenot/WFDefProxy literature) on undefended vs. defended traces; open- and closed-world; retrain on defended traffic (**adaptive attacker**), not only test a model trained on undefended data.
- **Metrics:** accuracy, precision/recall, false positives; bandwidth overhead (%); latency overhead (time-to-first-byte, page load); CPU and memory on Windows; DNS and routing leaks (pcap of the physical adapter); connection reliability (failed/aborted connections per 1000).
- **Conditions:** wired and Wi-Fi, packet loss/jitter profiles, several resolvers.
- **Acceptance rule:** "random padding", "encryption" or "changed packet sizes" alone are never evidence. Only a measured drop in classifier accuracy against an adaptive attacker counts, reported with its overhead.

## 6. CLUCKAUDIT levels for this area
| Level | Meaning | Example |
|---|---|---|
| verified | measured on this PC now | DoH answers came back; query padding present in the outgoing message |
| simulated | proven against the same code offline | padding math, fail-closed behaviour |
| research-stage | implemented but effectiveness only shown in literature/lab, not on this PC | a future padding transport |
| unsupported | CLUCKIFY cannot provide it here | ECH for browser traffic, VPN fingerprint hiding |
| unknown effectiveness | provided by a third party, not measurable by CLUCKIFY | "VPN says DAITA is on" |

Wording rules: never "invisible", "undetectable", "DPI-proof", "anonymous". Always name the observer the measure helps against and what stays visible.

## 7. Proposed next steps (after LEARNING / 0.3 service work)
1. Audit text: show "DoH query padding: verified (128-byte blocks)" and "response padding: not checked" honestly.
2. Get the overhead numbers from the full C&S 2022 paper (abstract/introduction ✅ read; PoPETs 2026 ✅ read). If acceptable, a **client-only "CLUCKDNS obfuscation" mode** (padding + decoy queries + jitter, opt-in, research-stage in the audit until lab-measured) is the most realistic first CLUCKOBSCURA feature.
3. **Conclusion so far:** a client-only CLUCKIFY feature cannot provide website-fingerprinting protection, and padding-only would be marketing, not protection. Realistic options are (a) detect/report a VPN that provides such defences (as *unknown effectiveness* – not measurable by CLUCKIFY) and (b) only if ever justified, an own tunnel with blocking defences, accepting roughly +100 % bandwidth and +70 % delay.
4. Decide whether an own-tunnel prototype is worth it; if yes, start with a lab harness (trace capture + classifier) **before** writing defence code.
