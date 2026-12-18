# WFP 0.3 – stage E test checklist (Windows): application proxy enforcement

Stage E **locks a program to one CLUCKIFY port**. The program may then only connect to that port (TCP, loopback); everything else is blocked:

| Layer | What it does |
|---|---|
| **WFP (service)** | Per program: block connect + accept for IPv4 and IPv6 (TCP *and* UDP – so direct DNS and QUIC too), plus ONE soft permit with a higher weight: TCP to exactly `127.0.0.1:PORT` (or `[::1]:PORT`). Strict Lockdown adds the two boot-time connect blocks from stage D. |
| **Proxy (Cluckify.exe)** | Every port checks who connects (process → image path, not the port number). A locked program is refused on every port except its own – needed because a VPN's hard permits can open loopback (measured with ProtonVPN in stage C). |
| **Identity** | The program file's SHA-256 is recorded when it is locked. If the file changes, the service raises a critical integrity warning (the lock still applies to the path). |

This is **enforcement, not routing**: the program must itself be set to use its port (SOCKS5 with remote DNS, or HTTP). If it is not, or the port is stopped, or the profile's kill switch has tripped, the program has **no network access** – never a fallback to a direct connection. Transparent redirection is CLUCKROUTE, later.

Safe Recovery and Strict Lockdown work as in stage D (one policy at a time, no mixing with blocks of the other policy). Safe rules that ended with the service can be **re-applied on request** (button / `cluckify-svc app reapply`), never automatically, and only if the program file is unchanged.

**Guided script (recommended):** `tools/stage-e-test.ps1` runs the repetitive curl/nslookup tests of §1–§7 and §9, asks before every administrative change (type JA), keeps an existing MANTRA lock (temporarily unlocked only with approval, re-locked afterwards), always cleans up, and writes `Desktop\cluckify-stage-e-results.txt` (PASS / FAIL / N/A / BEGRÆNSNING per test). Run it from an admin prompt:
```
powershell -ExecutionPolicy Bypass -File stage-e-test.ps1
```
For the Windows restart test it stops on purpose with the Strict lock in place; after the restart run it again with `-AfterRestart`.

**Test program:** `curl.exe` – it can be told exactly which proxy to use. Two CLUCKIFY ports are assumed: **3686** (Default) and **3687** (Default copy). Note anything that only worked on a second try (*unstable*).

## 0. Install and baseline
- [ ] Install from the extracted release folder: `cluckify-svc install` → *CLUCKIFY service 0.3.0-alpha.18 – stage E*. Start the new CLUCKIFY. Both ports running.
- [ ] `curl -sSI https://example.com` → 200; `curl -sSI -x socks5h://127.0.0.1:3686 https://example.com` → 200; same with 3687 → 200.
- [ ] `cluckify-recover --list --all` → note the third-party counts (stage D: total 389, ProtonVPN 34, Windows Firewall 150/48/10, ESET 60).

## 1. Lock (Safe Recovery) and the allowed path
- [ ] `cluckify-svc app bind 127.0.0.1:3686 "C:\Windows\System32\curl.exe"` → *only 127.0.0.1:3686 – 5 of 5 filters*. `cluckify-recover --list` → 4 *proxy binding – block* + 1 *proxy binding – permit 127.0.0.1:3686*; scope check OK.
- [ ] **Allowed:** `curl -sSI -x socks5h://127.0.0.1:3686 https://example.com` → 200. Forbindelser shows curl.exe on port 3686.

## 2. Bypass attempts (VPN **on** and **off**)
- [ ] **Direct:** `curl -sSI https://example.com` → fails.
- [ ] **Other CLUCKIFY port:** `curl -sSI -x socks5h://127.0.0.1:3687 https://example.com` → fails. VPN off: WFP refuses it; VPN on: the proxy refuses it – Forbindelser shows *program is bound to another CLUCKIFY endpoint (127.0.0.1:3686)*.
- [ ] **IPv6:** `curl -6 -sSI https://example.com` → fails.
- [ ] **LAN:** `curl -sSI http://192.168.1.1` (your router) → fails.
- [ ] **DNS direct (UDP):** `curl --dns-servers 9.9.9.9 -sSI https://example.com` (if your curl supports it) or note: curl's DNS goes through Windows' resolver – see §7.
- [ ] **QUIC/UDP:** `curl --http3-only -sSI https://cloudflare-quic.com` → fails (if your curl has HTTP/3; otherwise note "not available").
- [ ] **HTTP proxy mode on its own port:** `curl -sSI -x http://127.0.0.1:3686 https://example.com` → 200 (same port, other protocol – allowed).
- [ ] Other programs (browser, dx.bi, ProtonVPN) unaffected.

## 3. Existing connections
- [ ] Unbind (`cluckify-svc app unbind "C:\Windows\System32\curl.exe"`). Start a slow **direct** download in a second cmd (`curl -o NUL --limit-rate 200k https://nbg1-speed.hetzner.com/1GB.bin`) and a slow download **through 3686** in a third cmd (`curl -x socks5h://127.0.0.1:3686 -o NUL --limit-rate 200k https://nbg1-speed.hetzner.com/1GB.bin`).
- [ ] Lock curl to 3686 → the **direct** download stops (reset); the **proxied** one continues. Note both.

## 4. No silent fallback
- [ ] **Port stopped:** stop port 3686 in CLUCKIFY → `curl -x socks5h://127.0.0.1:3686 …` fails, direct still fails; dashboard: critical warning *curl.exe er låst til 127.0.0.1:3686, men der kører ingen CLUCKIFY-port der …* (+ pop-up). Start the port → works again, warning gone.
- [ ] **VPN required:** with the profile's kill switch on, disconnect ProtonVPN → `curl -x socks5h://127.0.0.1:3686 …` refused by the kill switch, direct still fails. Reconnect → works.

## 5. Service crash and Strict Lockdown
- [ ] **Safe:** `taskkill /f /im cluckify-svc.exe` → critical warning *the block/lock of curl.exe has ended*; direct curl now works (Safe Recovery), but **via 3687 is still refused by the proxy** (the journal still lists the lock until the service restarts). `sc start CluckifyService` → *ended … – re-apply with the button*; click **Genanvend ophørte Safe-regler** → locked again (5 of 5).
- [ ] Unbind, then `cluckify-svc app bind --strict 127.0.0.1:3686 "C:\Windows\System32\curl.exe"` → 7 of 7 (5 persistent incl. the permit, 2 boot-time). Repeat §2 quickly (direct fails, 3686 works, 3687 fails).
- [ ] `taskkill` → direct curl **still fails**, 3686 still works; restart → *intact*. **Windows restart** → right after login: direct curl fails; once CLUCKIFY runs, 3686 works.
- [ ] `cluckify-recover --tamper-test` → deletes one **block** filter → within ~30 s repaired + critical integrity warning; acknowledge it.

## 6. Identity (program file changed)
- [ ] Copy curl to a folder you own: `copy C:\Windows\System32\curl.exe "%USERPROFILE%\Desktop\Ny mappe\curltest.exe"`. Lock it (Safe) to 3686.
- [ ] Overwrite it with another program: `copy /y C:\Windows\System32\whoami.exe "%USERPROFILE%\Desktop\Ny mappe\curltest.exe"` → within ~30 s: critical integrity warning *program file changed since it was bound*; `app list` shows *PROGRAM FILE CHANGED*. Unbind it and delete the copy.

## 7. CLUCKAUDIT
- [ ] With curl locked to 3686, start the slow proxied download (§3) and run **Selvtest** while it runs → *WFP proxy lock: verified* (rules) and *WFP proxy enforcement: verified – observed N connection(s), all to 127.0.0.1:3686 and none elsewhere*; plus *assumed* for UDP/DNS.
- [ ] Run the self-test when curl is not running → *not running – start it …* (info, never "verified").
- [ ] DNS note: names curl resolves itself (without `socks5h`) are looked up by Windows' DNS client, not by curl – that is why the audit keeps DNS *assumed*. With `socks5h` the name goes through the proxy.

## 8. GUI and refusals
- [ ] Systemmonitor: start the slow proxied download, select a curl row → **Lås valgt program til en proxyport (admin) …** → menu lists the ports under Safe Recovery and Strict Lockdown → choose one → the confirmation explains "enforcement, not routing" → locked.
- [ ] Service page: **Lås program til en proxyport (admin) …** with the file picker → same menu.
- [ ] Refused: `app bind 0.0.0.0:3686 …`, `app bind 192.168.1.2:3686 …`, `app bind 127.0.0.1:3686 C:\Windows\System32\svchost.exe`, binding cluckify.exe, a Safe lock while a Strict rule exists, non-admin.

## 8b. Known limitation: software that redirects connections
Measured 2026-12-18: **with Proxifier running, a program locked to a CLUCKIFY port still reached the internet directly.** (Whether the lock holds with Proxifier closed is not yet proven on that PC – in those runs direct connections did not work even without a lock.) Proxifier's driver takes the connection before CLUCKIFY's soft WFP blocks are consulted. The same can apply to AdGuard (with its network driver active), WinDivert-based tools, download managers and traffic shapers. CLUCKIFY never overrides or changes other software, so it **detects and reports** it (self-test, dashboard, script pre-check). Make sure such software does not handle locked programs, or close it – then verify with the script.

## 8a. Troubleshooting: what did WFP block?
Windows can log every connection WFP blocks (event 5157: program, destination, port, filter). Enable it only while testing (admin cmd; the GUID works on every Windows language):
```
auditpol /set /subcategory:{0CCE9226-69AE-11D9-BED3-505054503030} /failure:enable
powershell -c "Get-WinEvent -FilterHashtable @{LogName='Security';Id=5157} -MaxEvents 300 | ? Message -match 'PROGRAM' | select -First 5 | fl TimeCreated,Message"
auditpol /set /subcategory:{0CCE9226-69AE-11D9-BED3-505054503030} /failure:disable
```
Found this way with MANTRA (2026-12-18): with its own *ChickenShield* adapter binding active, MANTRA resolves names itself over **TCP 53 to the VPN's DNS server** (10.2.0.1) on the VPN adapter and never uses a proxy – the lock correctly blocked it. With the adapter preference cleared (and MANTRA fully restarted), MANTRA uses WinHTTP with Windows' proxy setting and works through its port.

## 9. Recovery and clean-up
- [ ] With a Strict lock: `cluckify-recover --remove` (service running and stopped) → all CLUCKIFY objects removed, curl direct works, the lock is not re-created.
- [ ] `cluckify-recover --list --all` → third-party counts as in §0.
- [ ] Unbind everything → no CLUCKIFY objects.
