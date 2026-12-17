**CLUCKIFY – Privacy & Network Security Suite for Windows 10/11 (x64)**

Download `Cluckify.exe` below and run it. No installer, no admin rights, no telemetry.
Windows SmartScreen may warn because the file is not code-signed: *More info → Run anyway*.
Verify the download with `Cluckify.exe.sha256`.

### New in 0.2.0-alpha.1 – multiple endpoints
- **Endpoints page**: create, clone, rename, enable/disable and delete local proxy endpoints (e.g. `3686` Maximum · `3687` Balanced · `3688` VPN only)
- Every endpoint is an **independent proxy instance** with its own profile, rules, upstream, adapter binding, kill switch, fail-closed policy and log level
- A failing endpoint (e.g. port in use) never affects the others, and traffic never falls back to another profile
- Per-endpoint statistics (active, allowed, blocked, failed, bytes) and an "enforced protection" indicator
- New profile option **"Allow direct internet connections"** – untick it for VPN/upstream-only profiles that fail closed
- Profiles: duplicate, safe rename (endpoints follow), delete only when unused; per-profile log mode (all / blocked only / nothing)
- Rules created from the Connections page go to the profile of the endpoint the connection used
- Existing 0.1 settings are migrated automatically; listeners stay localhost-only by default

### Included since 0.1
- **CLUCKPROXY** – HTTP / HTTPS (CONNECT) / SOCKS5, IPv4 + IPv6, upstream chaining with remote DNS, adapter binding, fail-closed
- **CLUCKBLOCKER** – proxy-level rules per app, host, IP/CIDR and port; allowlist/blocklist; temporary rules; import/export; VPN kill switch
- **CLUCKMONITOR** – live proxied connections, system-wide view marking non-proxied traffic as *not protected*, optional private logs

### Important
Only applications configured to use an endpoint are filtered. This is an alpha: the Windows UI has not yet been tested on real hardware by the maintainers – please report problems under *Issues*.
