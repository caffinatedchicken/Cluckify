<p align="center"><img src="assets/cluckify.png" width="128" alt="CLUCKIFY logo"></p>

# CLUCKIFY – Privacy & Network Security Suite

A lightweight, free and open-source privacy and network tool for **Windows 10/11 (x64)**.
One small portable `.exe`, no installer, no drivers, no telemetry. An **optional** Windows service
(administrator rights, no driver) can lock chosen programs to a CLUCKIFY port at OS level.

> **Status: 0.3 – a hobby project by one person, honestly labelled.** CLUCKIFY protects the
> applications you point at its proxy, and – with the optional service – programs you lock to it.
> It does **not** force every program through it. Read [Honest status](#honest-status) and
> [What it does not do](#what-it-does-not-do) before you rely on it.

## Honest status

Please read this before trusting CLUCKIFY with anything important. Nothing here is meant to sell
more than what is there.

- **One maintainer, one test PC.** "Verified" in the self-test and the notes means *verified on the
  maintainer's Windows 11 Pro* (with ESET, AdGuard, ProtonVPN and Windows Firewall) and in a clean
  Windows Sandbox. Other machines, other antivirus, VPN or network software may behave differently.
- **Mostly AI-written code, tested by a human, not independently reviewed.** Most of the code was
  written with Claude (Anthropic); the maintainer designs, tests on Windows and decides. No security
  professional has audited it yet. Reviews and second opinions are very welcome.
- **The executables are not code-signed.** Windows SmartScreen will warn. Check the download against
  the `.sha256` file from the same release page. Signed releases are planned (BAWK Trust Root).
- **Coverage is partial by design.** The proxy protects programs that use it; the optional service
  locks the programs you choose. Everything else goes around CLUCKIFY – the self-test counts those
  connections and the System monitor lists them as *not protected*.
- **Known bypasses are documented, not hidden:** software with its own redirecting network driver
  (measured: Proxifier while running) can take traffic before CLUCKIFY's rules; loopback is **not** covered – a locked program can reach other programs on the
  same PC (measured), so an unlocked local proxy or relay is a way around the lock; IPv6, LAN and QUIC
  blocking are not measured on the test PC; Windows' DNS client can resolve names for locked programs
  unless they use remote DNS through the proxy. Details: [docs/GUIDE.md](docs/GUIDE.md).
- **The self-test says what it knows:** *verified* (measured now), *simulated* (proven in a controlled
  test), *unstable* (passed only after a retry), *assumed* (cannot be measured locally). An honest
  "assumed" is better than a green tick that is not true.
- **CLUCKMIRROR only knows your list.** It stops names that imitate the domains *you* list (look-alike
  characters are blocked; a name used elsewhere or one letter off is reported). It cannot recognise a fake
  of a site you did not list, or a real site that was hacked. It checks names, never page contents.
- **It complements an antivirus; it does not replace one.**

**Testers welcome.** If you try CLUCKIFY on your own PC – especially with a different antivirus,
VPN or network setup – please report what worked and what did not as a
[GitHub issue](https://github.com/caffinatedchicken/Cluckify/issues). No account with anyone else,
no telemetry: issues are the only feedback channel.

## Modules

| Module | Status | What it does |
|---|---|---|
| **CLUCKPROXY** | ✅ working | Local proxy endpoints (default `127.0.0.1:3686`): HTTP, HTTPS (CONNECT) and SOCKS5 on each port, IPv4 + IPv6, upstream chaining (HTTP or SOCKS5 with auth), bind to a network adapter, fail-closed. No TLS interception, ever. |
| **Endpoints** | ✅ new in 0.2 | **Multiple independent endpoints**, each with its own profile (e.g. `3686` Maximum · `3687` Balanced · `3688` VPN only): create, clone, rename, enable/disable, delete; per-endpoint statistics and protection status. A failing endpoint never affects the others; no fallback between profiles. |
| **CLUCKBLOCKER** | ✅ proxy-level | Per-application, host, domain (incl. subdomains), IP, CIDR and port rules. Blocklist or allowlist (default-deny) mode. Temporary permissions (1 h / 24 h). Network profiles with import/export. VPN kill switch. |
| **CLUCKMONITOR** | ✅ working | Live list of proxied connections (app, PID, destination, route, bytes, duration, status), one-click block/allow, plus a read-only **system-wide** view that clearly marks connections that bypass the proxy as *not protected*. Optional on-disk logs with retention and a privacy mode. |
| **CLUCKDNS** | ✅ new in 0.2 (alpha) | Encrypted DNS (DoH) per endpoint, fail-closed, with verified presets (Quad9, Cloudflare, AdGuard, Control D) or a custom URL; bootstrap IPs avoid plaintext lookups. |
| **CLUCKFILTER** | ✅ new in 0.2 (alpha) | Blocklists per profile (HaGeZi, StevenBlack or your own URL/file), subdomain matching, own rules override lists, downloads only on click, SHA-256 + 3 versions with rollback. |
| **CLUCKAUDIT** | ✅ new in 0.2 (alpha) | Self-test page: live tests and simulations per endpoint (relay, fail-closed upstream/DNS, kill-switch drop, blocklists, exposure) reported as *verified*, *simulated*, *unstable*, *assumed*, *not protected* or *failed*. English and Danish. |
| **CLUCKGUARD** | ✅ new in 0.2.1 (user mode) | Per profile: allowed destination ports and "block local network" (incl. DNS-rebinding protection), checked before every rule. Templates NORMAL / STRICT. System-wide per-app enforcement (WFP) planned for 0.3 – see [docs/APP_PROTECTION.md](docs/APP_PROTECTION.md). |
| **HARD DENY** | ✅ new in 0.2.2 | Rules that block on **every** endpoint before anything else – no allow rule, list or profile can override them. One-click emergency block ("Block everywhere") from the Connections page. |
| **CLUCKBAN** | ✅ new in 0.2.2 (opt-in) | Fail2Ban-inspired, purely defensive quarantine: a program that repeatedly tries forbidden ports, local addresses or sends invalid proxy requests is refused on all endpoints for a while. Blocklist hits never count; whitelist, manual release, reason shown, CLUCKIFY/system processes never quarantined. |
| **CLUCKIFY service (WFP)** | ✅ 0.3.0-rc.2, stages A–E verified on Windows (with documented limits) – **[user guide](docs/GUIDE.md) · [dansk](docs/GUIDE_DA.md)** | Optional Windows service: can **block programs you choose or lock them to one CLUCKIFY port** (up to 4 rules), under **Safe Recovery** (ends with a warning if the service stops) or **Strict Lockdown** (persistent + boot-time filters – stays through crashes, service stops and reboots; checked every 30 s and repaired with a warning). A locked program may only reach its port – no direct internet, LAN, DNS, UDP/QUIC, IPv6 or other ports; it must be set to use that proxy (enforcement, not routing – no fallback). Emergency tool `cluckify-recover`. Plan: [docs/WFP_PLAN.md](docs/WFP_PLAN.md), test: [docs/WFP_STAGE_E_TEST.md](docs/WFP_STAGE_E_TEST.md). The portable proxy works without it. |
| **CLUCKCOMPANION** | 🗺️ long-term | Optional browser extension for what a proxy cannot see inside HTTPS (tracking parameters, WebRTC, status). |
| **CLUCKBOX** | 🗺️ planned | Application isolation. Research only – see [ROADMAP.md](ROADMAP.md). |

UI: native Win32 (no web framework, no runtime), dark and light theme, system tray, English and Danish.

## Quick start

1. Download `Cluckify.exe` from [Releases](../../releases) (or build it, see below) and run it.
   Windows SmartScreen may warn because the file is not code-signed: *More info → Run anyway*.
2. The proxy starts on **127.0.0.1:3686**.
3. Point an application at it, for example:
   - **Firefox:** Settings → Network Settings → Manual proxy → *SOCKS Host* `127.0.0.1`, Port `3686`, SOCKS v5, and tick *Proxy DNS when using SOCKS v5*.
   - **Chrome/Edge:** start with `--proxy-server="socks5://127.0.0.1:3686"`.
   - **Proxifier:** add proxy `127.0.0.1:3686`, type SOCKS5 (or HTTPS). **Important:** add a rule `Cluckify.exe → Direct` (first in the list), otherwise Proxifier sends CLUCKIFY's own connections back into CLUCKIFY (a loop). CLUCKIFY refuses such loops and tells you, but the rule avoids them entirely.
   - **curl:** `curl -x socks5h://127.0.0.1:3686 https://example.com`
4. Watch connections appear under **Connections**; select one and press *Block host*.
5. Open **Self-test** and click *Run self-test* to see what is verified, assumed or not protected.
6. Want different protection for different apps? Open **Endpoints → New endpoint** (gets the next free port, e.g. `127.0.0.1:3687`, with its own profile), adjust that profile under **Profiles**, and point the other app at the new port.

Settings live in `%APPDATA%\Cluckify\config.json`. Upstream passwords are encrypted with Windows DPAPI for your user account. Delete the folder to reset everything.

## What it does not do

- It does **not** change Windows Firewall, routing, DNS or proxy settings, and installs **no drivers**. The portable `.exe` installs nothing; the optional service is installed only when you run `cluckify-svc install` yourself, and `cluckify-svc uninstall` removes it and all of CLUCKIFY's own filters (third-party filters are never touched).
- Applications that are not configured to use CLUCKPROXY are **not filtered**. The *System monitor* shows them as **"Bypasses proxy – NOT protected"**, and the dashboard counts them.
- The kill switch protects **proxied** traffic only. It closes and refuses proxy connections when your VPN adapter goes down; it cannot stop other apps from using the normal network.
- UDP through SOCKS5 (`UDP ASSOCIATE`) is not supported yet.
- Host names are resolved by the profile's DNS choice: encrypted DoH (fail-closed) or Windows DNS; with an upstream proxy the upstream resolves them. Apps that resolve names themselves (e.g. SOCKS5 without "Proxy DNS") bypass this. Details in [SECURITY.md](SECURITY.md).

Per-program locks through the Windows Filtering Platform arrived in 0.3 (optional service). System-wide enforcement for every program is planned – see [ROADMAP.md](ROADMAP.md).

## Building

Requires Go 1.24+. There are **no third-party Go dependencies** – only the standard library and Windows system DLLs.

```bash
./build.sh            # → dist/Cluckify.exe (cross-compiles from Linux/macOS too)
go test ./...         # core tests (proxy, rules, config, monitor) run on any OS
go run ./cmd/cluckify # on Linux/macOS: headless proxy for development
```

`build.sh` regenerates the icon/manifest resource with `windres` (mingw-w64) when available; otherwise the committed `rsrc_windows_amd64.syso` is used.

## Documentation

[PRIVACY_GATEWAY plan](docs/PRIVACY_GATEWAY.md) · [ARCHITECTURE](ARCHITECTURE.md) · [SECURITY](SECURITY.md) · [THREAT_MODEL](THREAT_MODEL.md) · [ROADMAP](ROADMAP.md) · [DEVELOPMENT_STATUS](DEVELOPMENT_STATUS.md) · [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md) · [docs/RESEARCH.md](docs/RESEARCH.md)

## Principles

Privacy by design · offline-first · no telemetry, analytics, accounts, ads or subscriptions · no silent external connections · no automatic fallback to an unprotected route · least privilege · secure defaults · explicit user control.

## Kort på dansk

CLUCKIFY er et lille, gratis open source-program til Windows. Det samler en lokal proxy (HTTP/HTTPS/SOCKS5 på `127.0.0.1:3686`), firewallregler pr. program, vært og port, en VPN kill switch og en live netværksmonitor i én portabel .exe. Programmet kræver ikke administratorrettigheder og sender intet ud. Kun programmer, du har sat op til at bruge proxyen, bliver beskyttet, og alt andet vises tydeligt som "IKKE beskyttet". Brugerfladen kan vises på dansk under *Proxy og profiler → Sprog*.

## License

[GNU General Public License v3.0](LICENSE). Copyright © 2026 CLUCKIFY contributors.


## Troubleshooting: "no internet after a restart" with Proxifier

CLUCKIFY is fail-closed on purpose. Two situations look like "the internet is broken":

1. **Proxifier starts with Windows, CLUCKIFY does not.** Proxifier then sends traffic to 127.0.0.1:3686/3687 where nothing listens, so every proxied program fails. Fix (since 0.3.0-alpha.3): Profiles page → **Start CLUCKIFY with Windows** (it starts quietly in the notification area; "Start proxy when CLUCKIFY opens" is switched on with it). It is a normal per-user startup entry – no admin rights, visible and removable in Task Manager → Startup.
2. **A port has the kill switch on and the VPN is not connected yet.** That port refuses all traffic until the VPN is up – nothing leaks. Since 0.3.0-alpha.2 CLUCKIFY says so once (notification), keeps a red line on the dashboard and in the tray tooltip, and tells you when traffic flows again. ProtonVPN's own (permanent) kill switch can block in the same way until ProtonVPN is connected.
