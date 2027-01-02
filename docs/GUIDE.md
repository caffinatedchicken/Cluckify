# Locking a program to CLUCKIFY – user guide (0.3)

*Dansk version: [GUIDE_DA.md](GUIDE_DA.md)*

This guide is for everyday use. The technical design is in [WFP_PLAN.md](WFP_PLAN.md).

## What it does – and what it does not

CLUCKIFY can **lock a program to one CLUCKIFY port** (for example MANTRA → `127.0.0.1:3687`). A locked program can then only talk to that port: no direct internet, no other port, no DNS of its own, no UDP/QUIC, no IPv6, no LAN.

It is **enforcement, not routing**. CLUCKIFY does not redirect the program; the program must itself be set to use the proxy (SOCKS5 with remote DNS, or HTTP). If it is not, it simply has no network. There is **no silent fallback**: if CLUCKIFY or its proxy is not running, the program gets no connection – it does not fall back to direct internet.

## Before you start

1. Install the service once (administrator command prompt, in the unpacked release folder): `cluckify-svc install`.
2. Start CLUCKIFY and make sure the port you want to use is running (Profiles page).
3. Set the program to use that port as its proxy.

**After a Windows restart, start CLUCKIFY again.** The service and the lock start by themselves, but the proxy that the program talks to lives in CLUCKIFY itself. Without it the locked program has no network (safe, but annoying). Tip: put a shortcut to `Cluckify.exe` in `shell:startup`.

## Locking a program

**Service (WFP)** page → **Lock program to a proxy port (admin) …** → choose the program from the running list or browse to its `.exe` → choose the port → choose the policy:

| | Safe Recovery | Strict Lockdown |
|---|---|---|
| If the CLUCKIFY service stops or crashes | the lock ends, with a **critical warning** | the lock **stays** |
| After a Windows restart | gone (re-apply by hand) | active from early boot |
| Good for | trying things out, programs that update often | programs that must never go online without CLUCKIFY |

Safe and Strict cannot be mixed at the same time; remove one before using the other. Up to 4 programs.

**When a program updates,** its file changes. CLUCKIFY notices (it checks the file's SHA-256) and shows an integrity warning. Lock the new file again to confirm it. If the program moved to a new folder, remove the old lock and lock the new path.

## CLUCKMIRROR – look-alike domains

Page **CLUCKMIRROR**. List the domains that matter to you (your bank, mitid.dk, borger.dk …; one per line – extra
words on a line are that domain's own other domains). CLUCKIFY then stops names that only *look* like them:

- **Blocked:** look-alike characters – `rnicrosoft.com` ("rn" looks like "m"), `gіthub.com` with a Cyrillic "і",
  `pr0ton.me`.
- **Reported, allowed** (blocked if you tick *block all*): the name used elsewhere – `mitid-dk.com`,
  `mitid.dk.refund-now.net`, `mitid.com` – or one letter off a long name – `borgr.dk`.
- A harmless site that gets caught: put it under *Approved names*. *Try a name* shows what would happen.

It only knows your list and only checks names: it cannot spot a fake of a site you did not list, or a real site
that was hacked.

## Checking that it works

Run the **self-test** while the program is in use. Look for *WFP proxy enforcement – verified: observed N connection(s) … all to 127.0.0.1:PORT*. The **Connections** page shows each connection the program makes through CLUCKIFY.

## If something goes wrong

- **The program has no network:** is CLUCKIFY running, and is the program set to the right port? Is its old lock pointing at a deleted file (self-test → WFP integrity)?
- **Remove a lock:** **Service (WFP)** page → *Unblock / unlock program (admin) …*, or `cluckify-svc app unbind "<path>"`.
- **Emergency – CLUCKIFY itself will not cooperate:** administrator command prompt → `"C:\Program Files\CLUCKIFY\cluckify-recover" --remove` → type `REMOVE`. This deletes **only CLUCKIFY's own** filters (never ProtonVPN's, Windows Firewall's or anyone else's) and works even when the service is stopped. `--list` shows what is there without changing anything.
- **Warnings stay until you acknowledge them** (dashboard button, or `cluckify-svc ack`). That is deliberate: a lost lock must not disappear silently.

## Known limits (measured or not measured – stated honestly)

- Software with its **own network driver that redirects traffic** (measured: Proxifier while it runs) can take a locked program's connections before CLUCKIFY's filters are asked. The dashboard warns while such a program is running. Proxifier can also leave fake `127.x` addresses in Windows' DNS cache after it is closed; `ipconfig /flushdns` clears them.
- **Loopback is not covered by a lock (measured 2026-12-26).** A program locked to a CLUCKIFY port cannot reach the internet directly, but it *can* open new connections to other programs on the same PC (127.0.0.1). Measured: a locked, restarted Firefox reached a test listener on 127.0.0.1:8000. So a locked program could hand its traffic to an *unlocked* local program – another proxy, Proxifier, any local relay – and get out that way. Cause measured on the test PC: ProtonVPN's hard permit "ProtonVPN permit IPv4 loopback" wins over CLUCKIFY's soft blocks (the self-test names such rules); CLUCKIFY never overrides other software's rules. Note that a locked program can always pass data to an unlocked one (pipes, files); only system-wide enforcement (stage F) can close that.
- **Safe Recovery has a startup window (designed, 0.3.1).** A Safe lock ends whenever the service stops. After a *clean* stop (shutdown, restart, service stop) the service puts it back by itself when it starts again; after a crash or kill it does not – then you decide (that is what Safe Recovery is for). Between shutdown and the moment the service has started and re-applied the lock, the program is **not** locked. The service starts automatically (not delayed), so the window is the first seconds of Windows start-up (measured on the test PC: 7 s); the dashboard reports how many seconds it was. **WFP does not cut connections that are already open**: a locked program that started before its lock came back keeps those first connections until it is restarted – CLUCKIFY names such programs ("was already running … restart it") and the self-test's enforcement check fails for them until then. Programs that start with Windows (Discord, Steam …) are the ones at risk. For a program that must never be online unlocked, use **Strict Lockdown** (persistent and boot-time filters, active before any program starts).
- **Trusted updates of locked programs (0.3.1).** WFP matches a lock by path, so an updated program stays locked. CLUCKIFY also records the file's SHA-256 and who validly signed it (Authenticode subject and issuing CA, verified offline by Windows, revocation lookups off). When the file changes and the new file carries a valid signature from the same subject *and* CA, the identity is refreshed with a calm note. Unsigned, invalid or a different signer gives the red integrity warning – the lock stays in force either way.
- With `socks5://` (local name lookup) Windows' DNS client resolves the name, not the program, and that cannot be blocked per program. Use `socks5h://` or an HTTP proxy.
- **IPv6, LAN and QUIC** blocking is built in but was not measured on the test PC (no IPv6, no router, no HTTP/3 curl).
- **Embedded browsers (WebView2)** run as a shared `msedgewebview2.exe` and are not covered by a per-program lock (planned: CLUCKTREE).
- A program that starts **another executable** gives that one its own, unlocked network access.

## Windows SmartScreen

CLUCKIFY is not code-signed (a free open-source project without a certificate budget). SmartScreen may warn the first time. Every release on GitHub lists the SHA-256 of each file so you can check what you downloaded.
