# WFP 0.3 – stage D test checklist (Windows)

Stage D adds **Strict Lockdown for a program you choose** (at most 4), next to Safe Recovery from stage C. The two policies **never mix**: all blocked programs use the same policy, and there is no direct switching – unblock everything under one policy before using the other.

A Strict Lockdown block is six CLUCKIFY filters whose only condition is the program's app ID:

| Filters | Kind | When it enforces |
|---|---|---|
| connect + accept, IPv4 + IPv6 (4) | **persistent** | whenever the Base Filtering Engine runs – with or without the CLUCKIFY service |
| connect, IPv4 + IPv6 (2) | **boot-time** | from early boot until BFE has loaded the persistent filters |

Same pattern as the Strict canary verified in stage B. The block stays through **service crashes, service stops and Windows restarts** until you unblock it or use the emergency tool. The service also checks the filters **every 30 seconds** and at every start: if someone removed or disabled them, it puts them back in one transaction and raises a **critical integrity warning** that stays on the dashboard until you acknowledge it.

Order of operations (fails towards *blocked*): blocking writes the journal first, then applies the filters; unblocking removes the filters first, then writes the journal. A crash in between never leaves a program silently unblocked.

**Test program:** `C:\Windows\System32\curl.exe` (TCP) and `nslookup.exe` (UDP). Nothing else depends on them. Note anything that only worked on a second try (*unstable*).

## 0. Install
- [ ] Unpack the release and install **from that folder** (admin cmd): `cluckify-svc install` → first line *CLUCKIFY service 0.3.0-alpha.16 – stage D* (alpha.15 had an install bug: see DEVELOPMENT_STATUS), *Installed the emergency tool cluckify-recover.exe*, no warning.
- [ ] Start the new CLUCKIFY (GUI) and check the version.
- [ ] Baseline: `curl -sI https://example.com` → 200; `nslookup example.com 9.9.9.9` → answer; `cluckify-svc app list` → none.
- [ ] Note `cluckify-recover --list --all`: the filter counts of ProtonVPN and Windows Firewall (to compare at the end).

## 1. Notifications (policy)
- [ ] Settings → *Notifikationer*: four separate check boxes (Information, Blokerede forbindelser, Sikkerhedshændelser, Kritiske advarsler). Your previous "Alle" shows all four ticked.
- [ ] Untick the first three, keep *Kritiske advarsler*, Gem. Click *Kopiér* on the dashboard → **no** pop-up.
- [ ] Untick *Kritiske advarsler* → a confirmation explains what you lose; answer **No** → it stays ticked.
- [ ] (Later steps produce critical pop-ups while the ordinary categories are off – that is the check that critical warnings are independent.)

## 2. Strict block and real enforcement
- [ ] `cluckify-svc app block --strict "C:\Windows\System32\curl.exe"` → OK, *6 of 6 filters (Strict Lockdown – persistent + boot-time …)*, scope check OK.
- [ ] `cluckify-recover --list` → 6 filters *CLUCKIFY program block (Strict Lockdown, stage D)*: 4 `persistent=true`, 2 `boottime=true`; provider and sublayer `persistent=true`.
- [ ] VPN **off** and **on**: `curl -sSI https://example.com` → fails; `curl -sSI -x socks5h://127.0.0.1:3686 https://example.com` → refused by the proxy.
- [ ] Established connection: start the slow download (stage C §2) **before** blocking, then block with `--strict` → note whether it is reset.
- [ ] UDP: `app block --strict "C:\Windows\System32\nslookup.exe"` → `nslookup example.com 9.9.9.9` times out; unblock nslookup afterwards.
- [ ] Other programs (browser, ProtonVPN, Proxifier apps) unaffected.
- [ ] Self-test: *WFP program block: verified* (… Strict Lockdown – persistent + boot-time …) and *assumed* (traffic and early boot).

## 3. Persistence: crash, stop, restart
- [ ] **Crash:** `taskkill /f /im cluckify-svc.exe` → `curl -sSI https://example.com` **still fails**. Within ~15 s: critical pop-up and dashboard line *CLUCKIFY-tjenesten kører ikke – Windows håndhæver stadig Strict Lockdown-blokeringen af curl.exe …* (not "the block has ended").
- [ ] `sc start CluckifyService` → `cluckify-svc app list` → 6 of 6; *Last event … intact after service start … (previous service process ended uncleanly)*; dashboard line gone.
- [ ] **Clean stop:** `sc stop CluckifyService` → curl still fails. `sc start CluckifyService` → 6 of 6.
- [ ] **Windows restart** with the block active → log in → `curl -sSI https://example.com` fails **immediately** (try it as the first thing, even before CLUCKIFY's window opens) → `sc query CluckifyService` → RUNNING → `cluckify-svc app list` → 6 of 6, intact.
- [ ] Service-disable side effect (stage B finding): `sc config CluckifyService start= disabled` → `cluckify-recover --list` → filters **not** disabled; curl still fails. `sc config CluckifyService start= auto` afterwards.

## 4. Integrity (unauthorized rule change)
- [ ] `cluckify-recover --tamper-test` → type `TAMPER` → *Deleted filter {…}. The journal was NOT changed.*
- [ ] Within ~30 s: critical pop-up *Strict Lockdown-integritet*; dashboard *Uløste kritiske advarsler* shows *Strict Lockdown-filtre manglede … repaired at …* and a button *Kvittér advarsler (admin) …*.
- [ ] `cluckify-svc app list` → 6 of 6 again, plus an *INTEGRITY:* line. Self-test: *WFP integrity: not protected* (it was missing for a while).
- [ ] Click *Kvittér advarsler* → the warning and the button disappear; `app list` has no INTEGRITY line.

## 5. Unlock
- [ ] GUI: *Fjern blokering (admin) …* → curl.exe → `curl -sSI https://example.com` → 200 at once. `cluckify-recover --list` → **no** CLUCKIFY objects (provider and sublayer gone too).
- [ ] Block again with the GUI button *Bloker program – Strict Lockdown (admin) …* (the confirmation explains persistence) → 6 of 6 → unblock with `cluckify-svc app unblock "C:\Windows\System32\curl.exe"`.

## 6. Emergency recovery
- [ ] Block curl with `--strict`. **Service stopped:** `sc stop CluckifyService` → `"C:\Program Files\CLUCKIFY\cluckify-recover" --remove` → REMOVE → *Removed 8 object(s). Verified …* → curl works → `sc start CluckifyService` → curl **still works** (the block is not re-created), `app list` → none.
- [ ] Block again with `--strict`. **Service running:** `cluckify-recover --remove` → REMOVE → curl works; within 30 s the service does **not** re-create the block; `app list` → none.

## 7. Refusals
- [ ] With a Strict block active: `cluckify-svc app block "C:\Windows\System32\nslookup.exe"` (Safe) → refused (*Strict Lockdown is active … direct switching is disabled*); `cluckify-svc canary safe` → refused.
- [ ] With a Safe block active: `app block --strict …` → refused (*Safe Recovery is active …*).
- [ ] `app block --strict "C:\Windows\System32\svchost.exe"` → refused (critical Windows program); `app block --strict "C:\Program Files\CLUCKIFY\cluckify.exe"` → refused.
- [ ] From a **non-admin** cmd: `cluckify-svc app block --strict …` → refused.
- [ ] `cluckify-svc uninstall` while a Strict block exists → refused, nothing changed.

## 8. ProtonVPN and Windows Firewall
- [ ] `cluckify-recover --list --all` → ProtonVPN and Windows Firewall filter counts as in step 0; only CLUCKIFY's own objects changed.
- [ ] ProtonVPN connects/disconnects normally with a Strict block active; its kill switch still works. Windows Firewall stays on.

## 9. Clean up
- [ ] Unblock everything → `cluckify-recover --list` → no CLUCKIFY objects → (optional) `cluckify-svc uninstall`.
