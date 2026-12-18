# CLUCKIFY – guidet test af stadie E (proxy-håndhævelse) på Windows.
#
# Kør i en ADMIN-PowerShell eller admin-cmd:
#   powershell -ExecutionPolicy Bypass -File stage-e-test.ps1
# Efter en genstart af Windows (afsnit 7):
#   powershell -ExecutionPolicy Bypass -File stage-e-test.ps1 -AfterRestart
#
# Scriptet spørger om lov (skriv JA) før hver ændring: låse, nedbrud,
# genstart af tjenesten, tamper-test, nødværktøj. Det rydder op til sidst og
# låser MANTRA igen, hvis det var låst før. Resultater:
#   Skrivebord\cluckify-stage-e-results.txt
# Intet sendes nogen steder hen – kun de curl/nslookup-kald, du ser.
param([switch]$AfterRestart)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Inst    = Join-Path $env:ProgramFiles 'CLUCKIFY'
$Svc     = Join-Path $Inst 'cluckify-svc.exe'
$Rec     = Join-Path $Inst 'cluckify-recover.exe'
$Curl    = Join-Path $env:SystemRoot 'System32\curl.exe'   # IKKE PowerShell-aliaset "curl"
$NsLook  = Join-Path $env:SystemRoot 'System32\nslookup.exe'
$EP1     = '127.0.0.1:3686'
$EP2     = '127.0.0.1:3687'
$Url     = 'https://example.com'
$BigUrl  = 'https://nbg1-speed.hetzner.com/1GB.bin'
$Work    = Join-Path $env:USERPROFILE 'cluckify-stage-e'
$Copy    = Join-Path $Work 'curltest.exe'
$State   = Join-Path $Work 'state.txt'
$Out     = Join-Path ([Environment]::GetFolderPath('Desktop')) 'cluckify-stage-e-results.txt'

$script:pass = 0; $script:fail = 0; $script:na = 0; $script:lim = 0
$script:mantra = $null      # @{Path=..; EP=..} hvis MANTRA var låst
$script:mantraStrict = $false
$script:keepForRestart = $false

function Log($s) { Write-Host $s; Add-Content -Path $Out -Value $s -Encoding UTF8 }
function Head($s) { Log ''; Log ('=== ' + $s + ' ===') }

function Ask($what) {
    Write-Host ''
    Write-Host ('>>> ' + $what) -ForegroundColor Yellow
    $a = Read-Host 'Skriv JA for at fortsætte (alt andet springer over)'
    $ok = ($a -eq 'JA' -or $a -eq 'ja')
    if (-not $ok) { Log ('    sprunget over: ' + $what) }
    return $ok
}

function Result($name, $status, $detail) {
    switch ($status) {
        'PASS' { $script:pass++ ; $c = 'Green' }
        'FAIL' { $script:fail++ ; $c = 'Red' }
        'N/A'  { $script:na++   ; $c = 'Gray' }
        'BEGRÆNSNING' { $script:lim++ ; $c = 'Cyan' }
    }
    $line = '{0,-12} {1} – {2}' -f $status, $name, $detail
    Write-Host $line -ForegroundColor $c
    Add-Content -Path $Out -Value $line -Encoding UTF8
}

# curl: returnerer @{Code=exit; Text=output}
function CurlRun([string[]]$a) {
    # ToString() gives curl's own message, not PowerShell's NativeCommandError block.
    $o = (& $Curl @a 2>&1 | ForEach-Object { $_.ToString() }) -join ' '
    return @{ Code = $LASTEXITCODE; Text = $o.Trim() }
}
function CurlHead([string[]]$extra) {
    $a = @('-sS', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '10') + $extra
    return CurlRun $a
}

# ExpectDirect: a direct test only means something if direct connections
# work WITHOUT a lock (baseline). Otherwise it is N/A, never PASS.
$script:directBase = $true
function ExpectDirect($name, [string[]]$extra, [bool]$ok) {
    if (-not $script:directBase) {
        $r = CurlHead $extra
        Result $name 'N/A' ('direkte forbindelser virker heller ikke uden lås på denne pc lige nu (exit ' + $r.Code + ') – testen siger intet om låsen')
        return
    }
    Expect $name $extra $ok
}

# Forventer adgang (ok=$true) eller afvisning (ok=$false).
# A WFP refusal is immediate (measured 10–50 ms). A refusal that takes
# seconds came from something else (dead network, fake DNS address), so it
# proves nothing about the lock and is reported N/A, never PASS.
function Expect($name, [string[]]$extra, [bool]$ok) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = CurlHead $extra
    $ms = $sw.ElapsedMilliseconds
    $got = ($r.Code -eq 0)
    $txt = ('exit ' + $r.Code + ': ' + ($r.Text -replace '\s+', ' '))
    if (-not $ok -and -not $got -and $r.Code -eq 7 -and $ms -gt 1000) {
        Result $name 'N/A' ($txt + ' – afvisningen tog ' + $ms + ' ms; CLUCKIFYs filtre afviser på under 100 ms, så noget andet stoppede forbindelsen (dødt net eller falsk DNS-adresse)')
        return
    }
    if ($got -eq $ok) { Result $name 'PASS' $txt } else { Result $name 'FAIL' $txt }
}

function SvcRun([string[]]$a) {
    $o = & $Svc @a 2>&1 | Out-String
    Add-Content -Path $Out -Value ('    > cluckify-svc ' + ($a -join ' ')) -Encoding UTF8
    Add-Content -Path $Out -Value (($o.Trim() -split "`n" | ForEach-Object { '      ' + $_.TrimEnd() }) -join "`n") -Encoding UTF8
    return $o
}
function AppList { return (& $Svc app list 2>&1 | Out-String) }
# HasRule: an ACTIVE block or lock for $p (not an "Ended (Safe)" line).
function HasRule($p) { return ((AppList) -match ('(Bound|Blocked) program:\s+' + [regex]::Escape($p))) }

function Bind($ep, $path, [bool]$strict) {
    $a = @('app', 'bind')
    if ($strict) { $a += '--strict' }
    $a += @($ep, $path)
    $o = SvcRun $a
    return ($o -match 'OK:')
}
function Unbind($path) { $o = SvcRun @('app', 'unbind', $path); return ($o -match 'OK:') }

function FindMantra {
    $l = AppList
    foreach ($line in ($l -split "`n")) {
        if ($line -match 'Bound program:\s+(.+?MANTRA[^\s]*\.exe)\s+.\s+only\s+(\S+)') {
            $script:mantra = @{ Path = $Matches[1].Trim(); EP = $Matches[2].Trim() }
            $script:mantraStrict = ($l -match 'Strict Lockdown')
        }
    }
}

function RelockMantra {
    if ($null -eq $script:mantra) { return }
    if (HasRule $script:mantra.Path) { return }
    if (Ask ('Lås MANTRA igen til ' + $script:mantra.EP + ' (som før testen)?')) {
        if (Bind $script:mantra.EP $script:mantra.Path $script:mantraStrict) { Log '    MANTRA er låst igen.' }
        else { Log '    ADVARSEL: MANTRA kunne ikke låses igen – gør det fra Tjeneste-siden.' }
    }
}

function Cleanup {
    Head 'Oprydning'
    foreach ($p in @($Curl, $NsLook, $Copy)) {
        if (HasRule $p) { [void](Unbind $p) }
    }
    if (Test-Path $Copy) { Remove-Item $Copy -Force -ErrorAction SilentlyContinue }
    RelockMantra
    if ((AppList) -match 'Ended \(Safe\)|WARNING:|INTEGRITY:') {
        if (Ask 'Testen har efterladt advarsler (ophørte Safe-regler / integritet). Kvittér dem (cluckify-svc ack)?') { [void](SvcRun @('ack')) }
    }
}

function WfpCounts {
    $t = & $Rec --list --all 2>&1 | Out-String
    $c = [ordered]@{}
    foreach ($line in ($t -split "`n")) {
        if ($line -match '^(protonvpn|windows-firewall|other|microsoft)\s+(.+?)\s{2,}(\d+)\s') {
            $k = $Matches[1] + ': ' + $Matches[2].Trim()
            if ($c.Contains($k)) { $c[$k] = [int]$c[$k] + [int]$Matches[3] } else { $c[$k] = [int]$Matches[3] }
        }
    }
    return $c
}

function WaitFor($pattern, $seconds) {
    for ($i = 0; $i -lt $seconds; $i += 5) {
        Start-Sleep 5
        if ((AppList) -match $pattern) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------- start

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'Kør scriptet fra en ADMIN-PowerShell eller admin-cmd.' -ForegroundColor Red; exit 2 }
foreach ($f in @($Svc, $Rec, $Curl, $NsLook)) {
    if (-not (Test-Path $f)) { Write-Host ('Mangler: ' + $f) -ForegroundColor Red; exit 2 }
}
New-Item -ItemType Directory -Force -Path $Work | Out-Null

Log ''
Log ('CLUCKIFY stadie E – testkørsel ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ((& $Svc version 2>&1 | Out-String).Trim())

# ---------------------------------------------------------------- efter genstart
if ($AfterRestart) {
    Head '7. Efter genstart af Windows (Strict Lockdown)'
    ExpectDirect 'Direkte forbindelse efter genstart (skal fejle)' @($Url) $false
    $q = (sc.exe query CluckifyService | Out-String)
    if ($q -match 'RUNNING') { Result 'Tjenesten startede af sig selv' 'PASS' 'RUNNING' } else { Result 'Tjenesten startede af sig selv' 'FAIL' $q.Trim() }
    Start-Sleep 3
    Expect ('Tilladt vej via ' + $EP1) @('-x', ('socks5h://' + $EP1), $Url) $true
    $l = AppList
    if ($l -match 'curl\.exe.+7 of 7') { Result 'Låsen intakt efter genstart' 'PASS' '7 af 7 filtre' } else { Result 'Låsen intakt efter genstart' 'FAIL' (($l -split "`n" | Select-String 'curl') -join ' ') }
    if (Test-Path $State) { $m = Get-Content $State; if ($m.Count -ge 2) { $script:mantra = @{ Path = $m[0]; EP = $m[1] }; $script:mantraStrict = ($m.Count -ge 3 -and $m[2] -eq 'strict') } }
    Cleanup
    Head 'Resultat'
    Log ('PASS {0} · FAIL {1} · N/A {2} · begrænsninger {3}' -f $script:pass, $script:fail, $script:na, $script:lim)
    Log ('Fuld log: ' + $Out)
    exit 0
}

# ---------------------------------------------------------------- 0. udgangspunkt
Head '0. Udgangspunkt (intet låst af testen endnu)'
# Målt 2026-12-18: med Proxifier kørende kom en låst curl.exe direkte på nettet –
# Proxifiers driver tager forbindelsen, før CLUCKIFYs filtre spørges.
$redir = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(Proxifier|AdguardSvc|Adguard|IDMan|WinDivert)$' } | Select-Object -ExpandProperty ProcessName -Unique
if ($redir) {
    Log ('ADVARSEL: ' + ($redir -join ', ') + ' kører. Software med egen netværksdriver kan lade låste programmer gå uden om låsen.')
    if (-not (Ask 'Fortsæt alligevel? (Anbefalet: luk dem først – svar nej, luk dem, og start scriptet igen.)')) { exit 1 }
    Log ('Testen kører med: ' + ($redir -join ', '))
}
FindMantra
if ($script:mantra) {
    Log ('MANTRA er låst til ' + $script:mantra.EP + ' – den bevares og låses igen til sidst.')
    Set-Content -Path $State -Value @($script:mantra.Path, $script:mantra.EP, $(if ($script:mantraStrict) { 'strict' } else { 'safe' })) -Encoding UTF8
}
foreach ($p in @($Curl, $NsLook)) {
    if (HasRule $p) { Log ('BEMÆRK: ' + $p + ' har allerede en regel – den fjernes først.'); [void](Unbind $p) }
}
# Software like Proxifier can leave fake loopback addresses in Windows' DNS
# cache after it is closed (measured 2026-12-18: example.com -> 127.211.0.48).
# Clearing the cache only drops cached answers; nothing else is changed.
& ipconfig /flushdns | Out-Null
Log 'Windows DNS-cache tømt (ipconfig /flushdns).'
$host0 = ([uri]$Url).Host
$fake = @(Resolve-DnsName -Name $host0 -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '127.*' } | ForEach-Object { $_.IPAddress })
if ($fake.Count -gt 0) {
    Log ('ADVARSEL: ' + $host0 + ' slås op til ' + ($fake -join ', ') + ' (loopback). Et omdirigeringsprogram (fx Proxifier) giver falske adresser – luk det, og start scriptet igen.')
}
$b0 = CurlHead @($Url)
if ($b0.Code -eq 0) { Result 'curl direkte (udgangspunkt)' 'PASS' 'exit 0' }
else {
    $script:directBase = $false
    Result 'curl direkte (udgangspunkt)' 'N/A' ('exit ' + $b0.Code + ': ' + $b0.Text + ' – direkte forbindelser virker ikke på denne pc lige nu, så de direkte tests markeres N/A. Tjek VPN, Proxifier og internetforbindelse.')
}
Expect ('curl via ' + $EP1) @('-x', ('socks5h://' + $EP1), $Url) $true
Expect ('curl via ' + $EP2) @('-x', ('socks5h://' + $EP2), $Url) $true
$v6 = CurlHead @('-6', $Url)
$hasV6 = ($v6.Code -eq 0)
Log ('IPv6 uden lås: ' + $(if ($hasV6) { 'virker' } else { 'virker ikke på dette netværk (exit ' + $v6.Code + ')' }))
$cfg = Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway -and $_.InterfaceAlias -notmatch 'Proton|WireGuard|TAP|tun|VPN' } | Select-Object -First 1
$gw = $null
if ($cfg) { $gw = [string](($cfg.IPv4DefaultGateway | Select-Object -First 1).NextHop) }
$in = Read-Host ('Routerens adresse til LAN-testen [Enter = ' + $gw + ']')
if ($in) { $gw = $in.Trim() }
$lanBase = $null
if ($gw) { $lanBase = CurlRun @('-sS', '-o', 'NUL', '--max-time', '5', ('http://' + $gw + '/')) }
$hasLan = ($lanBase -and ($lanBase.Code -eq 0 -or $lanBase.Code -eq 52 -or $lanBase.Code -eq 56 -or $lanBase.Code -eq 35))
Log ('LAN (' + $gw + ') uden lås: ' + $(if ($hasLan) { 'kan nås' } else { 'kan ikke nås med HTTP – LAN-testen springes over' }))
$hasH3 = ((& $Curl -V 2>&1 | Out-String) -match 'HTTP3')
$before = WfpCounts
Log 'Fremmede WFP-filtre (før):'
foreach ($k in $before.Keys) { Log ('    ' + $k + ' = ' + $before[$k]) }

try {
# ---------------------------------------------------------------- 1. Safe
Head '1. Safe Recovery: curl låst til 3686'
if (Ask ('Lås curl.exe til ' + $EP1 + ' under Safe Recovery?')) {
    if (-not (Bind $EP1 $Curl $false)) { Result 'Lås curl (Safe)' 'FAIL' 'se log' } else {
        Result 'Lås curl (Safe)' 'PASS' '5 filtre'
        Start-Sleep 2
        Expect ('Tilladt: SOCKS5 via ' + $EP1) @('-x', ('socks5h://' + $EP1), $Url) $true
        Expect ('Tilladt: HTTP-proxy via ' + $EP1) @('-x', ('http://' + $EP1), $Url) $true
        ExpectDirect 'Direkte forbindelse (skal fejle)' @($Url) $false
        Expect ('Anden CLUCKIFY-port ' + $EP2 + ' (skal fejle)') @('-x', ('socks5h://' + $EP2), $Url) $false
        if ($hasV6) { Expect 'IPv6 direkte (skal fejle)' @('-6', $Url) $false } else { Result 'IPv6' 'N/A' 'intet IPv6 på netværket' }
        if ($hasLan) { Expect ('LAN ' + $gw + ' (skal fejle)') @(('http://' + $gw + '/')) $false } else { Result 'LAN' 'N/A' 'routeren svarer ikke på HTTP' }
        if ($hasH3) { Expect 'QUIC/HTTP3 direkte (skal fejle)' @('--http3-only', 'https://cloudflare-quic.com') $false } else { Result 'QUIC' 'N/A' 'denne curl kan ikke HTTP/3 – UDP-blokeringen testes med nslookup herunder' }
        # DNS-lækage: socks5:// (uden h) slår navnet op lokalt via Windows' DNS-klient.
        $r = CurlHead @('-x', ('socks5://' + $EP1), $Url)
        if ($r.Code -eq 0) { Result 'DNS via Windows'' DNS-klient' 'BEGRÆNSNING' 'socks5:// (lokalt navneopslag) virker – opslaget laves af Windows'' DNS-klient, ikke af curl, og kan ikke blokeres pr. program. Brug socks5h://' }
        else { Result 'DNS via Windows'' DNS-klient' 'N/A' ('exit ' + $r.Code) }

        # Etableret forbindelse
        if (-not $script:directBase) { Result 'Åben direkte forbindelse afbrudt ved låsning' 'N/A' 'direkte forbindelser virker ikke uden lås' }
        elseif (Ask 'Test af en allerede åben forbindelse: fjern låsen kort, start en langsom direkte download, og lås igen?') {
            [void](Unbind $Curl)
            $p = Start-Process -FilePath $Curl -ArgumentList @('-sS', '-o', 'NUL', '--limit-rate', '300k', '--max-time', '25', $BigUrl) -PassThru -WindowStyle Hidden
            $null = $p.Handle   # keep the handle, or ExitCode can be empty afterwards
            Start-Sleep 4
            [void](Bind $EP1 $Curl $false)
            $done = $p.WaitForExit(30000)
            if ($done -and $p.ExitCode -ne 28 -and $p.ExitCode -ne 0) { Result 'Åben direkte forbindelse afbrudt ved låsning' 'PASS' ('curl exit ' + $p.ExitCode) }
            elseif ($done) { Result 'Åben direkte forbindelse afbrudt ved låsning' 'FAIL' ('curl kørte videre til exit ' + $p.ExitCode + ' (28 = tidsgrænse nået)') }
            else { $p.Kill(); Result 'Åben direkte forbindelse afbrudt ved låsning' 'FAIL' 'hang' }
        }

        # UDP/TCP-DNS: lås nslookup (kan ikke bruge en proxy) – alt skal fejle.
        if (Ask ('Lås nslookup.exe til ' + $EP1 + ' (Safe) for at teste UDP og TCP DNS?')) {
            if (Bind $EP1 $NsLook $false) {
                $u = & $NsLook -timeout=3 -retry=1 example.com 9.9.9.9 2>&1 | Out-String
                if ($u -match 'Addresses?:\s+\S+' -and $u -notmatch 'timed out|time-?out') { Result 'UDP DNS (nslookup → 9.9.9.9) skal fejle' 'FAIL' 'fik svar' } else { Result 'UDP DNS (nslookup → 9.9.9.9) skal fejle' 'PASS' 'intet svar' }
                $t = & $NsLook -vc -timeout=3 -retry=1 example.com 9.9.9.9 2>&1 | Out-String
                if ($t -match 'Addresses?:\s+\S+' -and $t -notmatch 'timed out|time-?out') { Result 'TCP DNS (nslookup -vc) skal fejle' 'FAIL' 'fik svar' } else { Result 'TCP DNS (nslookup -vc) skal fejle' 'PASS' 'intet svar' }
                [void](Unbind $NsLook)
            } else { Result 'Lås nslookup' 'FAIL' 'se log' }
        }

        # Fingeraftryk
        if (Ask ('Fingeraftryk: kopiér curl.exe til ' + $Copy + ', lås kopien, og overskriv den med whoami.exe?')) {
            Copy-Item $Curl $Copy -Force
            if (Bind $EP1 $Copy $false) {
                Copy-Item (Join-Path $env:SystemRoot 'System32\whoami.exe') $Copy -Force
                Log '    venter op til 45 s på integritetscheck ...'
                if (WaitFor 'PROGRAM FILE CHANGED' 45) { Result 'Ændret programfil opdaget' 'PASS' 'INTEGRITY + PROGRAM FILE CHANGED' } else { Result 'Ændret programfil opdaget' 'FAIL' 'ikke set inden for 45 s' }
                [void](Unbind $Copy)
            } else { Result 'Lås kopien' 'FAIL' 'se log' }
            Remove-Item $Copy -Force -ErrorAction SilentlyContinue
        }

        # Nedbrud under Safe
        if (Ask 'Nedbrud under Safe: dræb tjenesten (taskkill), test, og start den igen?') {
            taskkill.exe /f /im cluckify-svc.exe | Out-Null
            Start-Sleep 3
            ExpectDirect 'Safe: direkte efter nedbrud (låsen ophører – skal virke)' @($Url) $true
            Expect ('Safe: anden port ' + $EP2 + ' efter nedbrud (proxyen afviser stadig)') @('-x', ('socks5h://' + $EP2), $Url) $false
            sc.exe start CluckifyService | Out-Null
            Start-Sleep 5
            $l = AppList
            if ($l -match 'Ended \(Safe\)') { Result 'Safe: ophørt lås rapporteret ved start' 'PASS' 'Ended (Safe)' } else { Result 'Safe: ophørt lås rapporteret ved start' 'FAIL' 'ingen Ended-linje' }
        }
    }
    Cleanup
}

# ---------------------------------------------------------------- 2. Strict
Head '2. Strict Lockdown: curl låst til 3686'
$needUnlockMantra = ($script:mantra -and -not $script:mantraStrict -and (HasRule $script:mantra.Path))
$go = $true
if ($needUnlockMantra) {
    $go = Ask 'Strict kan ikke blandes med Safe: MANTRA (Safe) skal låses op under Strict-testen og låses igen bagefter. OK?'
    if ($go) { [void](Unbind $script:mantra.Path) }
}
if ($go -and (Ask ('Lås curl.exe til ' + $EP1 + ' under STRICT LOCKDOWN?'))) {
    if (-not (Bind $EP1 $Curl $true)) { Result 'Lås curl (Strict)' 'FAIL' 'se log' } else {
        Result 'Lås curl (Strict)' 'PASS' '7 filtre'
        Start-Sleep 2
        Expect ('Strict: tilladt via ' + $EP1) @('-x', ('socks5h://' + $EP1), $Url) $true
        ExpectDirect 'Strict: direkte (skal fejle)' @($Url) $false
        Expect ('Strict: anden port ' + $EP2 + ' (skal fejle)') @('-x', ('socks5h://' + $EP2), $Url) $false

        if (Ask 'Strict nedbrud: dræb tjenesten, test, og start den igen?') {
            taskkill.exe /f /im cluckify-svc.exe | Out-Null
            Start-Sleep 3
            ExpectDirect 'Strict: direkte efter nedbrud (skal stadig fejle)' @($Url) $false
            Expect ('Strict: via ' + $EP1 + ' efter nedbrud (skal virke)') @('-x', ('socks5h://' + $EP1), $Url) $true
            sc.exe start CluckifyService | Out-Null
            Start-Sleep 5
            if ((AppList) -match 'curl\.exe.+7 of 7') { Result 'Strict: intakt efter genstart af tjenesten' 'PASS' '7 af 7' } else { Result 'Strict: intakt efter genstart af tjenesten' 'FAIL' 'se log' }
        }

        if (Ask 'Tamper-test: slet ét af curl''s Strict-filtre bag tjenestens ryg (cluckify-recover --tamper-test)?') {
            $t = 'TAMPER' | & $Rec --tamper-test 2>&1 | Out-String
            Add-Content -Path $Out -Value $t -Encoding UTF8
            Log '    venter op til 45 s på reparation ...'
            if (WaitFor 'INTEGRITY:' 45) {
                if ((AppList) -match 'curl\.exe.+7 of 7') { Result 'Slettet filter repareret og rapporteret' 'PASS' 'INTEGRITY + 7 af 7' } else { Result 'Slettet filter repareret og rapporteret' 'FAIL' 'INTEGRITY, men ikke 7 af 7' }
            } else { Result 'Slettet filter repareret og rapporteret' 'FAIL' 'ingen INTEGRITY inden for 45 s' }
            if (Ask 'Kvittér integritetsadvarslen (cluckify-svc ack)?') { [void](SvcRun @('ack')) }
        }

        if (Ask 'Nødværktøj: fjern ALLE CLUCKIFY-objekter med cluckify-recover --remove (også MANTRA-låsen, hvis den er der – den låses igen til sidst)?') {
            $t = & $Rec --remove --yes 2>&1 | Out-String
            Add-Content -Path $Out -Value $t -Encoding UTF8
            ExpectDirect 'Efter nødværktøj: direkte virker igen' @($Url) $true
            Log '    venter 40 s – låsen må ikke komme tilbage ...'
            Start-Sleep 40
            ExpectDirect 'Efter 40 s: direkte virker stadig (ikke genskabt)' @($Url) $true
            if ((AppList) -match 'Blocked programs: none') { Result 'Journal: ingen regler efter nødværktøj' 'PASS' 'none' } else { Result 'Journal: ingen regler efter nødværktøj' 'FAIL' 'se log' }
        }

        if (Ask 'Windows-genstart med Strict-lås: lås curl igen (Strict) og stop her? Genstart så selv, og kør scriptet med -AfterRestart.') {
            if (-not (HasRule $Curl)) { [void](Bind $EP1 $Curl $true) }
            if ($script:mantra) { Set-Content -Path $State -Value @($script:mantra.Path, $script:mantra.EP, $(if ($script:mantraStrict) { 'strict' } else { 'safe' })) -Encoding UTF8 }
            Head 'Klar til genstart'
            Log 'Genstart Windows. Efter login: åbn en admin-PowerShell og kør:'
            Log ('  powershell -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -AfterRestart')
            Log ('PASS {0} · FAIL {1} · N/A {2} · begrænsninger {3} (indtil nu)' -f $script:pass, $script:fail, $script:na, $script:lim)
            $script:keepForRestart = $true
            exit 0
        }
    }
}
}
finally {
    # Always clean up – also after an error or Ctrl+C – except when the
    # run stops on purpose for the Windows restart test.
    if (-not $script:keepForRestart) { Cleanup }
}

# ---------------------------------------------------------------- 3. kompatibilitet
Head '3. ProtonVPN, Windows Firewall, ESET, AdGuard'
$after = WfpCounts
$diff = $false
foreach ($k in $before.Keys) {
    $b = $before[$k]; $a = $(if ($after.Contains($k)) { $after[$k] } else { 0 })
    if ($a -ne $b) { $diff = $true; Log ('    ændret: ' + $k + ' ' + $b + ' → ' + $a) }
}
if ($diff) { Result 'Fremmede WFP-filtre uændret' 'FAIL' 'se ændringer ovenfor – ProtonVPN ændrer sine egne filtre, hvis VPN''en har forbundet igen under testen' }
else { Result 'Fremmede WFP-filtre uændret' 'PASS' 'ProtonVPN, Windows Firewall, ESET, AdGuard m.fl. har samme antal filtre som før' }
Log 'Manuelt (valgfrit): afbryd og forbind ProtonVPN med en lås aktiv – den skal forbinde normalt.'

Head 'Resultat'
Log ('PASS {0} · FAIL {1} · N/A {2} · begrænsninger {3}' -f $script:pass, $script:fail, $script:na, $script:lim)
Log ('Fuld log: ' + $Out)
