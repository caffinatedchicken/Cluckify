# WFP 0.3 – stage A test checklist (Windows)

Stage A is **read-only**. Nothing in this checklist should change your network. If anything does, stop and report it.

Put `Cluckify.exe`, `cluckify-svc.exe` and `cluckify-recover.exe` from the same release in one folder.

## 1. Portable mode still independent
- [ ] Start Cluckify.exe **without** installing the service. Proxy, rules, lists and self-test work as in 0.2.5.
- [ ] Page **Tjeneste (WFP)** says "not installed" and "portable proxy mode"; the self-test shows *WFP service: info – not installed*.

## 2. Install
- [ ] Tjeneste → **Installer tjeneste (admin)** → confirm → UAC prompt → console window shows "installed to C:\Program Files\CLUCKIFY", "service is running".
- [ ] `C:\Program Files\CLUCKIFY` contains `cluckify-svc.exe` and `cluckify-recover.exe`. As a normal user, try to rename or delete one of them → **access denied**.
- [ ] `services.msc`: "CLUCKIFY service" – LocalSystem, automatic, running.

## 3. Read-only status
- [ ] Tjeneste → **Opdater**: shows version, stage A, number of WFP filters/providers, **CLUCKIFY's own WFP objects: 0**, Windows Firewall profiles.
- [ ] With ProtonVPN running: a **ProtonVPN** row appears (note the numbers with the kill switch off, standard and advanced/permanent).
- [ ] The list contains no **CLUCKIFY** row.
- [ ] Internet, ProtonVPN and Windows Firewall behave exactly as before (browse, connect/disconnect VPN).
- [ ] Self-test: *WFP service: verified*, *WFP objects: verified – CLUCKIFY owns no WFP objects*.

## 4. Pipe security
- [ ] `%ProgramData%\CLUCKIFY\service.log` lists each request with the client program path.
- [ ] (Optional, PowerShell as normal user) `[System.IO.Pipes.NamedPipeClientStream]::new(".", "cluckify-svc", "InOut")` connects; sending `{"v":1,"op":"addRule"}` + newline returns `"ok":false` with "not available in stage A" and the log shows *rejected request*.
- [ ] From another PC on the network the pipe is not reachable (remote clients are rejected) – only if you have a second PC.

## 5. Recovery tool
- [ ] Tjeneste → **Nødværktøj: vis (admin)**: "No CLUCKIFY WFP objects found", then a table of all providers (information only).
- [ ] `cluckify-recover --remove` says it is not available in stage A.

## 6. Restart and reboot
> Before rebooting: make sure CLUCKIFY starts with Windows **or** that Proxifier does not – otherwise proxied programs have no internet after the reboot for reasons unrelated to the service (see README → Troubleshooting). Compare with a reboot **without** the service installed if anything is blocked.

- [ ] `services.msc` → stop the service → Tjeneste shows "installed, not running"; network unaffected. Start it again → running.
- [ ] Task Manager → end `cluckify-svc.exe` → Windows shows the service stopped; network unaffected; Cluckify.exe keeps working.
- [ ] Reboot → service running again after login; status as before.

## 7. Uninstall
- [ ] Tjeneste → **Afinstaller tjeneste (admin)**: "Checked: no CLUCKIFY WFP objects exist", service removed, files removed (or scheduled for removal at next boot).
- [ ] ProtonVPN, Windows Firewall and other security software are unchanged.

Report: screenshots of the Tjeneste page (with and without ProtonVPN) and of the self-test, plus anything unexpected.
