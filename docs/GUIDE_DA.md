# Lås et program til CLUCKIFY – brugervejledning (0.3)

*English version: [GUIDE.md](GUIDE.md)*

Den her vejledning er til daglig brug. Det tekniske design står i [WFP_PLAN.md](WFP_PLAN.md).

## Hvad den gør – og hvad den ikke gør

CLUCKIFY kan **låse et program til én CLUCKIFY-port** (fx MANTRA → `127.0.0.1:3687`). Et låst program kan så kun tale med den port: intet direkte internet, ingen andre porte, intet eget DNS, ingen UDP/QUIC, ingen IPv6, intet lokalnetværk.

Det er **håndhævelse, ikke omdirigering**. CLUCKIFY sender ikke programmet nogen steder hen; programmet skal selv være sat til at bruge proxyen (SOCKS5 med fjern-DNS, eller HTTP). Er det ikke det, har det simpelthen intet net. Der er **ingen stille reserve**: kører CLUCKIFY eller proxyen ikke, får programmet ingen forbindelse – det falder ikke tilbage til direkte internet.

## Før du starter

1. Installer tjenesten én gang (kommandoprompt som administrator, i den udpakkede mappe): `cluckify-svc install`.
2. Start CLUCKIFY, og sørg for at porten, du vil bruge, kører (siden Profiler).
3. Sæt programmet til at bruge den port som proxy.

**Efter en genstart af Windows skal CLUCKIFY startes igen.** Tjenesten og låsen starter selv, men proxyen, programmet taler med, bor i selve CLUCKIFY. Uden den har det låste program intet net (sikkert, men irriterende). Tip: læg en genvej til `Cluckify.exe` i `shell:startup`.

## Lås et program

Siden **Tjeneste (WFP)** → **Lås program til en proxyport (admin) …** → vælg programmet fra listen over kørende programmer eller find dets `.exe` → vælg porten → vælg politik:

| | Safe Recovery | Strict Lockdown |
|---|---|---|
| Hvis CLUCKIFY-tjenesten stopper eller går ned | låsen ophører, med en **kritisk advarsel** | låsen **bliver** |
| Efter genstart af Windows | væk (genanvendes i hånden) | aktiv fra tidlig opstart |
| God til | at prøve ting af, programmer der opdateres tit | programmer der aldrig må gå på nettet uden CLUCKIFY |

Safe og Strict kan ikke blandes samtidig; fjern den ene, før du bruger den anden. Op til 4 programmer.

**Når et program opdateres,** ændres dets fil. CLUCKIFY opdager det (den tjekker filens SHA-256) og viser en integritetsadvarsel. Lås den nye fil igen for at godkende den. Er programmet flyttet til en ny mappe, så fjern den gamle lås og lås den nye sti.

## CLUCKMIRROR – dobbeltgænger-domæner

Siden **CLUCKMIRROR**. Skriv de domæner, der betyder noget for dig (din bank, mitid.dk, borger.dk …; ét pr.
linje – flere ord på en linje er domænets egne andre domæner). Så stopper CLUCKIFY navne, der kun *ligner* dem:

- **Blokeret:** forvekslelige tegn – `rnicrosoft.com` ("rn" ligner "m"), `gіthub.com` med et kyrillisk "і",
  `pr0ton.me`.
- **Meldt, tilladt** (blokeret, hvis du sætter flueben i *bloker også*): navnet brugt et andet sted –
  `mitid-dk.com`, `mitid.dk.refund-now.net`, `mitid.com` – eller én stavefejl fra et langt navn – `borgr.dk`.
- En uskyldig side, der bliver fanget: skriv den under *Godkendte navne*. *Afprøv et navn* viser, hvad der ville ske.

Den kender kun din liste og tjekker kun navne: den kan ikke se en forfalskning af en side, du ikke har skrevet
på, eller en rigtig side, der er blevet hacket.

## Tjek at det virker

Kør **selvtesten**, mens programmet er i brug. Se efter *WFP-proxyhåndhævelse – verificeret: observerede N forbindelse(r) … alle til 127.0.0.1:PORT*. Siden **Forbindelser** viser hver forbindelse, programmet laver gennem CLUCKIFY.

## Hvis noget går galt

- **Programmet har intet net:** Kører CLUCKIFY, og er programmet sat til den rigtige port? Peger en gammel lås på en slettet fil (selvtest → WFP-integritet)?
- **Fjern en lås:** Siden **Tjeneste (WFP)** → *Fjern blokering / lås (admin) …*, eller `cluckify-svc app unbind "<sti>"`.
- **Nødsituation – CLUCKIFY selv vil ikke samarbejde:** kommandoprompt som administrator → `"C:\Program Files\CLUCKIFY\cluckify-recover" --remove` → skriv `REMOVE`. Det sletter **kun CLUCKIFYs egne** filtre (aldrig ProtonVPN's, Windows Firewalls eller andres) og virker også, når tjenesten er stoppet. `--list` viser, hvad der er, uden at ændre noget.
- **Advarsler bliver stående, til du kvitterer** (knap på oversigten, eller `cluckify-svc ack`). Det er med vilje: en tabt lås må ikke forsvinde i stilhed.

## Kendte begrænsninger (målt eller ikke målt – sagt ærligt)

- Software med **egen netværksdriver, der omdirigerer trafik** (målt: Proxifier, mens den kører), kan tage et låst programs forbindelser, før CLUCKIFYs filtre bliver spurgt. Oversigten advarer, mens sådan et program kører. Proxifier kan også efterlade falske `127.x`-adresser i Windows' DNS-cache, efter den er lukket; `ipconfig /flushdns` fjerner dem.
- **Loopback er ikke dækket af en lås (målt 2026-12-26).** Et program låst til en CLUCKIFY-port kan ikke nå internettet direkte, men det *kan* åbne nye forbindelser til andre programmer på samme pc (127.0.0.1). Målt: en låst, genstartet Firefox nåede en testlytter på 127.0.0.1:8000. Et låst program kan altså aflevere sin trafik til et *ulåst* lokalt program – en anden proxy, Proxifier, et lokalt relæ – og slippe ud den vej. Årsag målt på test-pc'en: ProtonVPNs hårde tilladelse "ProtonVPN permit IPv4 loopback" vinder over CLUCKIFYs bløde blokeringer (selvtesten navngiver den slags regler); CLUCKIFY tilsidesætter aldrig andres regler. Bemærk at et låst program altid kan give data videre til et ulåst (pipes, filer); kun systemdækkende håndhævelse (trin F) kan lukke det.
- **Safe Recovery har et opstartsvindue (designet, 0.3.1).** En Safe-lås ophører, hver gang tjenesten stopper. Efter et *normalt* stop (nedlukning, genstart, stop af tjenesten) sætter tjenesten den selv på igen, når den starter; efter et nedbrud eller kill gør den ikke – så bestemmer du (det er det, Safe Recovery er til). Fra nedlukning til tjenesten er startet og har sat låsen på igen, er programmet **ikke** låst. Tjenesten starter automatisk (ikke forsinket), så vinduet er de første sekunder af Windows' opstart (målt på test-pc'en: 7 s); oversigten viser, hvor mange sekunder det var. **WFP afbryder ikke forbindelser, der allerede er åbne**: et låst program, der startede før låsen kom på igen, beholder de første forbindelser, til det genstartes – CLUCKIFY navngiver sådanne programmer ("kørte allerede … genstart den"), og selvtestens håndhævelsestjek fejler for dem indtil da. Det er programmer, der starter med Windows (Discord, Steam …), der er i fare. Et program, der aldrig må være online uden lås, skal have **Strict Lockdown** (vedvarende filtre og boot-filtre, aktive før noget program starter).
- **Betroede opdateringer af låste programmer (0.3.1).** WFP låser på sti, så et opdateret program forbliver låst. CLUCKIFY gemmer også filens SHA-256 og hvem der gyldigt har signeret den (Authenticode-emne og udstedende CA, tjekket uden netværk af Windows, tilbagekaldelsesopslag slået fra). Når filen ændres, og den nye fil har en gyldig signatur fra samme emne *og* CA, opdateres fingeraftrykket med en rolig note. Usigneret, ugyldig eller en anden udsteder giver den røde integritetsadvarsel – låsen gælder i begge tilfælde.
- Med `socks5://` (lokalt navneopslag) slår Windows' DNS-klient navnet op, ikke programmet, og det kan ikke blokeres pr. program. Brug `socks5h://` eller HTTP-proxy.
- Blokering af **IPv6, LAN og QUIC** er bygget ind, men blev ikke målt på test-pc'en (intet IPv6, ingen router, ingen curl med HTTP/3).
- **Indlejrede browsere (WebView2)** kører som en fælles `msedgewebview2.exe` og dækkes ikke af en lås pr. program (planlagt: CLUCKTREE).
- Et program, der starter **et andet program**, giver det andet program sin egen, ulåste netadgang.

## Windows SmartScreen

CLUCKIFY er ikke kodesigneret (et gratis open source-projekt uden budget til et certifikat). SmartScreen kan advare første gang. Hver udgivelse på GitHub viser SHA-256 for hver fil, så du kan tjekke, hvad du har hentet.
