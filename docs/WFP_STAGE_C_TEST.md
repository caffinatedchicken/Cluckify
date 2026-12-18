# WFP 0.3 – stage C test checklist (Windows)

Stage C blocks **one program you choose** (at most 4) under **Safe Recovery**. Each block is four WFP block filters (connect and accept, IPv4 and IPv6) whose only condition is that program's app ID. If the service stops or crashes, the block ends: the program has network access again, CLUCKIFY warns you, and it **never re-applies the block by itself**. Strict Lockdown for real programs is stage D.

**Test program:** Windows' own `curl.exe` (`C:\Windows\System32\curl.exe`) for TCP, and `nslookup.exe` for UDP. Nothing else on the PC depends on them.

As in stage B: install all three .exe from the same release (Tjeneste → *Installer tjeneste*), use an **admin** cmd in `C:\Program Files\CLUCKIFY`, and note anything that only worked on a second try (*unstable*).

## 0. Before blocking (baseline)
- [ ] `curl -sI https://example.com` → `HTTP/… 200`.
- [ ] `nslookup example.com 9.9.9.9` → an answer from 9.9.9.9.
- [ ] `cluckify-svc app list` → *Blocked programs: none*.

## 1. Block and verify real enforcement (VPN **off**)
- [ ] `cluckify-svc app block C:\Windows\System32\curl.exe` → OK, *4 of 4 filters*, scope check OK. `cluckify-recover --list` shows 4 filters named *CLUCKIFY program block (stage C)*, `persistent=false`.
- [ ] **New TCP connection:** `curl -sI https://example.com` → fails (e.g. *Failed to connect* / *Couldn't connect*). Note the exact message.
- [ ] **Through the proxy:** `curl -sSI -x socks5h://127.0.0.1:3686 https://example.com` → also fails.
  *Measured with alpha.8 (2026-12-18):* VPN off → WFP refused the loopback connection (`after 0 ms`); **ProtonVPN on → the loopback connection was allowed and CLUCKIFY's proxy connected out for curl (200 OK).** From alpha.9 the proxy itself refuses programs the service has blocked (reason *program blocked by the CLUCKIFY service* in Forbindelser), independent of loopback.
- [ ] **Other programs unaffected:** browser, ProtonVPN, Proxifier apps work as before.
- [ ] Self-test: *WFP program block: verified* (rules) and *assumed* (traffic – that is what you just tested).

## 2. Already established connection
- [ ] `cluckify-svc app unblock C:\Windows\System32\curl.exe`.
- [ ] Start a slow, long download in a **second** cmd: `curl -o NUL --limit-rate 200k https://nbg1-speed.hetzner.com/1GB.bin` (any large file works). Let it run.
- [ ] In the admin cmd: `cluckify-svc app block C:\Windows\System32\curl.exe`. Watch the download for 30 s: **does it stop, or continue?** Note the result. WFP may re-authorise existing flows when policy changes; we measure it.
- [ ] Unblock again; Ctrl+C the download.

## 3. UDP
- [ ] `cluckify-svc app block C:\Windows\System32\nslookup.exe`.
- [ ] `nslookup example.com 9.9.9.9` → timeout (*DNS request timed out*). Other programs still resolve names.
- [ ] `cluckify-svc app unblock C:\Windows\System32\nslookup.exe` → answer again.

## 4. With ProtonVPN connected (the important open question)
ProtonVPN has *hard permit* filters; a hard permit overrides CLUCKIFY's blocks. CLUCKIFY never creates hard permits and never changes Proton's.
- [ ] Connect ProtonVPN (standard kill switch, then also the advanced/permanent one if you use it).
- [ ] Block curl again; repeat 1 (new connection, via proxy) and 3 (nslookup).
- [ ] **Record exactly what gets through.** If curl gets through with the VPN on, the block is not effective there – that must be reported, not hidden, and decides the design of stage D/E.

## 5. Safe Recovery: service crash and stop
- [ ] With curl blocked: `taskkill /f /im cluckify-svc.exe`. Immediately: `curl -sI https://example.com` → **works again** (the block ended with the process).
- [ ] Within ~15 s CLUCKIFY (the window) shows **one** notification *"CLUCKIFY-tjenesten er stoppet – blokeringen af curl.exe er ophørt"* and a red line on the dashboard.
- [ ] `sc start CluckifyService`, `cluckify-svc app list` → *none* + **WARNING … curl.exe … had unrestricted network access … NOT blocked again automatically … uncleanly**. Self-test: *WFP recovery: not protected*. curl still works (not re-blocked).
- [ ] `cluckify-svc canary remove` acknowledges the warning.
- [ ] Repeat with `sc stop CluckifyService` (clean stop): same, but *"the service was stopped"*.

## 6. Refusals (nothing may change)
- [ ] `cluckify-svc app block "C:\Program Files\CLUCKIFY\cluckify-svc.exe"` and the path of your `Cluckify.exe` → refused (*part of CLUCKIFY*).
- [ ] `cluckify-svc app block C:\Windows\System32\svchost.exe` → refused (*critical Windows program*).
- [ ] `cluckify-svc app block C:\does\not\exist.exe` → refused (file not found).
- [ ] With curl blocked: `cluckify-svc canary strict` → refused (*programs are blocked under Safe Recovery*).
- [ ] With the Strict canary active: `app block …` → refused.
- [ ] Non-admin cmd: `cluckify-svc app block …` → refused.
- [ ] A fifth program → refused (max 4).

## 7. GUI
- [ ] Tjeneste → **Bloker program (admin)** → choose `curl.exe` → confirmation names the consequence (Safe Recovery) → UAC → console shows OK. **Opdater**: *blokeret: curl.exe (4 af 4 filtre)*.
- [ ] **Fjern blokering (admin)** → choose `curl.exe` → unblocked.

## 8. Emergency recovery
- [ ] With curl blocked and the service **running**: `cluckify-recover --remove` → note what happens (the filters belong to the service's own session; Windows may refuse to delete them from another session – the tool then says so and changes nothing).
- [ ] `sc stop CluckifyService` → `cluckify-recover --list` → no CLUCKIFY objects (they ended with the session).

**Report:** the outputs of 1–4 (especially 2 and 4), the notification in 5, and anything unexpected. Stage D (Strict Lockdown for a real program) starts only after this passes.
