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

#### 2.1a Client-side DNS obfuscation – patent, overhead figures, energy study (added 2026-12-17)

**Evidence levels used below:** **[P]** patent text (claims and the experiments described in it – not peer-reviewed); **[PR]** peer-reviewed publication; **[R]** independently reproduced (by a different team or by us). **No [R] result exists yet for any figure in this section.**

**US 12,375,501 B2 – "Encrypted traffic obfuscation method and system"** (pre-grant publication US 2024/0073221 A1)
- Assignees: University of Colorado Colorado Springs and University of Illinois System. Inventors: Alireza Vahid, Jafar Haadi Jafarian, Amirreza Niakanlahiji. Priority 2022-08-26, filed 2023-08-28, **granted 2025-07-29**, listed as active, adjusted expiry **2044-01-12** (Google Patents; legal status not guaranteed).
- The Illinois technology-transfer page lists the same technology (ID 2021-117) with "contact OTM" – no licence terms published.
- No EP, WO/PCT or other national family members are listed on the Google Patents page of the application (not a full freedom-to-operate search).
- **Independent claims 1 (system), 12 (method), 17 (medium)** [P]: select an obfuscation interval for the next transmission; at that interval check whether the transmit queue is empty or holds a packet; send either the real packet, length-adjusted with an obfuscation payload before encryption, or an encrypted fake packet. In plain words: **timer-slotted sending + padding + fake packets when idle** – exactly the design discussed for CLUCKDNS.
- Reported results [P] (same experiments as the C&S 2022 paper's abstract [PR]): padding-only multi-class accuracy 95.58 % (Google) / 95.59 % (Cloudflare); padding + fake queries 12.68 % / 19.98 %; **final method 7.36 % / 9.14 %** (about 300 sites per the patent – the paper's abstract says 200: unexplained). **Binary attacker ("is the user visiting site X?") still 66.49 % / 68 %** against a 50 % guess – the defence weakens, but does not remove, targeted monitoring.
- Timing [P]: queries are sent in random slots of 62–188 ms (≈125 ms average). **No added page-load latency is reported** – the most important number for users is missing.
- Bandwidth [P]: measured over the first 30 s after each page request. Google: queries ×14.07 (+52.99 KB), responses ×13.54 (+155.40 KB), stated total **+191.95 KB per page**. Cloudflare: queries ×12.19 (+39.71 KB), response multiplier missing in the text, +128.02 KB, stated total **+152.81 KB**.

**The bandwidth totals do not add up – investigation**
| Resolver | Query extra + response extra | Stated total | Gap |
|---|---|---|---|
| Google | 52.99 + 155.40 = **208.39 KB** | 191.95 KB | 16.44 KB |
| Cloudflare | 39.71 + 128.02 = **167.73 KB** | 152.81 KB | 14.92 KB |

- Not a KB/KiB mix-up (208.39 KB = 203.5 KiB) and not a single rounding error (both gaps ≈ 8–9 %).
- From the Google multipliers, the undefended DNS volume per page is 52.99/13.07 + 155.40/12.54 ≈ 4.05 + 12.39 = **16.45 KB** – which equals the Google gap (16.44 KB) to 0.01 KB. The stated total therefore looks like *(sum of extras) − baseline*, i.e. the baseline subtracted twice.
- Cloudflare cannot be checked the same way (response multiplier missing); the same pattern would imply a baseline of 14.92 KB and a response multiplier of ≈12.3×, which is plausible but unproven.
- **Conclusion:** most likely an arithmetic/reporting error in the patent text, not a measurement. Planning must use the **larger, conservative figures (≈208 KB Google, ≈168 KB Cloudflare per page, i.e. ≈11–14× the normal DNS traffic)** until the authors' data say otherwise. Open question for the authors/OTM.

**Patent and GPLv3 – blocking issue before any implementation**
- Public research does not grant a right to implement. A design that practises claims 1/12/17 would need a licence from the patent holders.
- GPLv3 §11 only covers patents of *contributors*. Under §12, if a third-party patent licence imposes conditions that contradict the GPL (royalties, no sublicensing, field-of-use limits), the code **cannot be distributed** under GPLv3 at all. Distribution from GitHub reaches US users, where the patent applies; the missing EU family only reduces, not removes, the risk.
- Options, in order: (1) ask Illinois OTM / UCCS for a **royalty-free, GPLv3-compatible licence covering all recipients**; (2) a design that clearly does not practise the claims, assessed by a patent attorney (e.g. RFC 8467 padding plus dummy queries **not** driven by a fixed send-interval/queue check) – CLUCKIFY's authors cannot judge this alone, and this is not legal advice; (3) do not implement.
- Until one of these is settled, CLUCKDNS obfuscation stays **research only**.
- **Decision (2026-12-17):** the patented method is **on hold**. It will not be implemented or reproduced (not even in a lab prototype) until patent rights and GPLv3 compatibility are clarified. The family appears to be US-only, but CLUCKIFY is distributed worldwide via GitHub, so that does not remove the issue.

**Jimenez-Berenguel, Moure-Garrido, Campo, Garcia-Rubio – "DNS Privacy Leaking Mitigation and Energy Costs" (Sensors 26(20) 6577, Oct 2026, open access)** [PR]
- Setup: one unrooted Pixel 8 Pro (Android 15), one mobile operator in Madrid; Do53, DoT, DoH, DoH/3, DoQ; Google, Cloudflare, Quad9, AdGuard (DoQ only Quad9/AdGuard); 100/300/500 dummy queries per 2 min, **burst vs. periodic**, 10 runs each; names from the Tranco list.
- Results: Do53 fastest, DoT/DoH slowest, DoH/3 and DoQ in between; Quad9 and AdGuard slower than Google/Cloudflare (AdGuard minimum RTT ≈45–50 ms vs. 15–25 ms). **Sending dummy queries as one burst costs about half the power of spreading them periodically** (e.g. DoT ≈1400 → 700 mW peak average).
- **Privacy effect not measured** in this paper – it refers to the authors' earlier DQF work (KL divergence). Burst vs. periodic is compared on energy only; whether a burst protects as well as periodic dummies against a timing classifier is not shown.
- Limitations stated by the authors: single device, OS, operator and location; BatteryStats at 1 Hz (no per-query energy); wall-clock timer; some low statistical power; resolver ranking depends on vantage point. No bandwidth figures.
- Code: github.com/perlab-uc3m/PowerConsumptionMeasurementsDNSqueries – **checked by cloning (2026-12-17): MIT licence** (GPLv3-compatible). Contents: an Android/Kotlin benchmark app (Do53, DoT, DoH, DoH/3 via Cronet, DoQ), Tranco domain lists and helper scripts (pull results and TLS key logs from a device). **The measurement results themselves are not in the repository** – the app writes CSVs on the phone. Useful as a reference design for a CLUCKDNS latency/cost benchmark; the MIT licence covers this code only and grants **no rights to the separate patented obfuscation method**.
- Relevance to CLUCKDNS (Windows desktop): energy matters mainly on laptops; the useful lesson is that **scheduling drives cost**, and that resolver choice changes latency more than protocol choice. Any CLUCKDNS experiment must measure privacy and cost together, since this paper and the patent each report only one side.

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

- **Adaptive Tamaraw** (Khajavi & Wang, *"Lightening the Load: A Cluster-Based Framework for a Lower-Overhead, Provable Website Fingerprinting Defense"*, NDSS 2026) [PR]:
  - Idea: start every page load with global Tamaraw rates; once an early classifier recognises the trace's **anonymity set** (sites clustered offline with k-anonymity / l-diversity), switch to that set's lighter rates. Keeps an information-theoretic (average-case) bound.
  - Threat model: local passive observer between client and Tor guard. Deployment: proposed as a pluggable transport in WFDefProxy / Tor Browser → like Tamaraw it needs a **cooperating endpoint** that pads and paces the other direction (the paper does not discuss a VPN setting).
  - Evaluation: **trace-based, not a live deployment**; closed world only (Sirinam 95 sites, AWF 100 sites; onion-service traces for generalisation); kFP, Tik-Tok, RF, LASERBEAK retrained on defended traces. **No open-world results.**
  - Overhead (L=1000, k=2): Sirinam bandwidth 258 % → 223 %, time 199 % → 135 %; AWF 182 %/207 % → 145 %/154 %. Out-of-training sites gain only ~2–7 points. Still far more expensive than anything a typical user would accept as an always-on feature.
  - Security: bound ≈41–43 % at k=7, L=100 (RF reaches 38–40 %); lower in a high-privacy mode at higher cost. Limitations stated by the authors: average-case bound, not per trace; **the switch itself leaks the anonymity set**; ~10 % of traces never switch and ~9 % switch to the wrong set; savings shrink as k grows; only Tamaraw instantiated.
  - Code: github.com/khashayarkhaj/Adaptive-Tamaraw – Python research code for offline trace experiments; **no licence file** (checked by cloning), so it is all-rights-reserved by default and cannot be reused in CLUCKIFY.
  - Relevance: confirms that provable WF defences remain heavy (>100 % bandwidth and time) and need a cooperating server; nothing CLUCKIFY can ship client-side.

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

## 7. Decisions and next steps

**Decisions (2026-12-17):**
- Traffic-obfuscation research must **not delay** the security roadmap (WFP enforcement, anti-bypass, CLUCKROUTE, PQ verification).
- Experimental obfuscation stays **separate from production security features** (own module, off by default, audit level *research-stage*) until effectiveness is measured and licensing is clear.
- The patented DNS obfuscation method (US 12,375,501) is on hold; no reproduction.
- Preferred path for website-fingerprinting protection: **optional integration with existing, audited defences** (e.g. a VPN providing Maybenot/DAITA), reported honestly as *provided by a third party – unknown effectiveness to CLUCKIFY*.

Earlier notes:
1. Audit text: show "DoH query padding: verified (128-byte blocks)" and "response padding: not checked" honestly.
2. **Patent first:** settle US 12,375,501 (licence or attorney-reviewed non-infringing design) before any CLUCKDNS obfuscation code. Then lab-measure privacy (multi-class *and* binary attacker) together with page-load latency and bandwidth (expect ≈11–14× DNS traffic, ≈170–210 KB per page). Only after that could a **client-only "CLUCKDNS obfuscation" mode** (opt-in, research-stage in the audit) be considered.
3. **Conclusion so far:** a client-only CLUCKIFY feature cannot provide website-fingerprinting protection, and padding-only would be marketing, not protection. Realistic options are (a) detect/report a VPN that provides such defences (as *unknown effectiveness* – not measurable by CLUCKIFY) and (b) only if ever justified, an own tunnel with blocking defences, accepting roughly +100 % bandwidth and +70 % delay.
4. Decide whether an own-tunnel prototype is worth it; if yes, start with a lab harness (trace capture + classifier) **before** writing defence code.
