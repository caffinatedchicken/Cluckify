# Security

## Reporting a vulnerability

Please open a private security advisory on GitHub (*Security → Report a vulnerability*) rather than a public issue. Include the version, steps to reproduce and impact.

## What CLUCKIFY guarantees (0.1.x)

For traffic that **an application sends through CLUCKPROXY**:

- Rules are evaluated before any outbound connection is made. Blocked destinations never receive a packet from the proxy.
- If an upstream proxy is configured and unreachable, the connection **fails**. It never falls back to direct.
- If a bind adapter is configured and missing, the connection **fails**.
- If the kill switch is armed and its adapter goes down, all proxied connections are closed within about 1 second and new ones are refused until the adapter returns.
- TLS is never decrypted. No certificates are generated or installed.
- With a SOCKS5 or HTTP upstream, destination host names are forwarded unresolved, so the PC does not make a local DNS lookup (remote DNS). This holds only if the client also sends host names (e.g. `socks5h://`, Firefox "Proxy DNS").
- With a DoH DNS setting (0.2+), host names are resolved over HTTPS to the chosen resolver, pinned to its bootstrap IPs. If that fails, the connection fails; Windows DNS is used only if the user explicitly ticks the fallback option, and the UI then no longer shows "encrypted DNS".
- Proxy loops (0.2+): a connection that comes from CLUCKIFY's own process (e.g. redirected back by Proxifier) is refused and reported. Configure Proxifier with `Cluckify.exe → Direct`.
- Blocklists (0.2+) are enforced only for profiles that select them and only once downloaded; a selected list that is missing is shown as "not downloaded – NOT enforced". Lists are fetched only on user action over HTTPS, validated, integrity-checked on every load, and can be rolled back.
- Each endpoint is an independent proxy instance: a failing endpoint never changes another endpoint's behaviour, and a connection is never handled with another endpoint's profile.

## What CLUCKIFY does NOT guarantee

- **Applications that ignore the proxy are not filtered or protected.** This includes Windows services, updaters, many games and any malware. CLUCKIFY shows them in the System monitor as *Bypasses proxy – NOT protected*.
- The kill switch is not a system-wide kill switch. Use your VPN client's own kill switch, or Windows Firewall rules, for that.
- With the "Windows DNS" setting, DNS goes through Windows' resolver and may leave outside a VPN tunnel.
- Per-application rules rely on identifying the client process from the Windows TCP table. A local process can lie about nothing here, but any local process **can use the proxy**: the proxy has no authentication because it listens on loopback only.
- VPN detection is a name-based heuristic, labelled as such.
- The `.exe` is not code-signed yet. Verify downloads with the SHA-256 checksum published with each release.

## Hardening built in

- Loopback-only listening by default. LAN exposure requires an explicit opt-in and is warned against in the UI.
- `asInvoker` manifest: never runs elevated.
- No third-party code at all; only the Go standard library and Windows system DLLs.
- Bounded concurrency (1024), handshake timeouts, size-limited header parsing for upstream responses, profile import size limit (8 MB) and validation.
- Upstream passwords are encrypted with DPAPI (current user) at rest and never exported in profiles.
- Logging is **off** by default. When it is on, logs are local, rotated daily, pruned after N days, and can omit destinations entirely (privacy mode).
- No network connection is ever made by CLUCKIFY itself. The only outbound traffic is what clients ask the proxy to make. The "GitHub" button on the About page opens your browser only when you click it.

## Supported versions

Only the latest release receives fixes during 0.x.

## CLUCKIFY's own network requests
CLUCKIFY itself only connects out when you ask it to:
- **Block list downloads** – when you press download/update (HTTPS only, no system proxy).
- **Encrypted DNS** – to the DoH resolver of a profile you set up, and the optional self-test lookup of example.com.
- **Update check (0.3.1)** – one HTTPS GET to `api.github.com/repos/caffinatedchicken/Cluckify/releases` when you press
  *Check for update*, or when CLUCKIFY opens if you turned that on (off by default). It sends only the
  User-Agent `CLUCKIFY` – no version, no ID. GitHub sees your IP address like any web request. Nothing is
  downloaded or installed: the release page opens in your browser. Self-installing updates come only with
  signed releases (BAWK Trust Root).
