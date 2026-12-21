# Тест VPN-сессии TRN от имени администратора.
# Сессия: trn.exe --vpn --vpn-duration 240s. Все проверки выполняются ВНУТРИ
# окна сессии (сразу после появления адаптера), отчёт — в vpn-test-report.txt.
# По завершении сессия отключается сама, маршруты восстанавливаются.
$ErrorActionPreference = 'SilentlyContinue'
Set-Location E:\Goprojects\trn
$report = 'E:\Goprojects\trn\vpn-test-report.txt'
$log    = 'E:\Goprojects\trn\vpn-test.log'

"=== START $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8
$r = New-Object System.Collections.Generic.List[string]
try {
    $p = Start-Process -FilePath 'E:\Goprojects\trn\trn.exe' `
        -ArgumentList '--vpn', '--vpn-duration', '240s' `
        -RedirectStandardOutput 'E:\Goprojects\trn\vpn-test.out.log' `
        -RedirectStandardError 'E:\Goprojects\trn\vpn-test.err.log' `
        -PassThru -NoNewWindow

    # Ждём появления адаптера TRN.
    $adapter = $null
    for ($i = 1; $i -le 60; $i++) {
        Start-Sleep -Seconds 1
        $adapter = Get-NetAdapter -Name 'TRN' -ErrorAction SilentlyContinue
        if ($adapter) { break }
    }
    if ($adapter) { $r.Add("adapter: $($adapter.Status) ifIndex=$($adapter.ifIndex) after=$($i)s") }
    else { $r.Add("adapter: NOT FOUND after 60s") }
    Start-Sleep -Seconds 3

    # ------- ПРОВЕРКИ ВНУТРИ ОКНА СЕССИИ -------
    $r.Add("--- IP on TRN adapter ---")
    $ip = Get-NetIPAddress -InterfaceAlias 'TRN' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ip) { $r.Add("IP: $($ip.IPAddress)/$($ip.PrefixLength)") } else { $r.Add("IP: NONE") }

    $r.Add("--- DNS on TRN adapter ---")
    $dns = Get-DnsClientServerAddress -InterfaceAlias 'TRN' -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($dns) { $r.Add("DNS: $($dns.ServerAddresses -join ',')") } else { $r.Add("DNS: NONE") }

    $r.Add("--- default routes ---")
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object { $_.ifIndex -ne $adapter.ifIndex } | ForEach-Object {
            $r.Add("route: ifIndex=$($_.ifIndex) nexthop=$($_.NextHop) metric=$($_.RouteMetric) $($_.InterfaceAlias)")
        }

    $r.Add("--- Find-NetRoute 1.1.1.1 ---")
    try {
        $fr = Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction Stop
        $r.Add("1.1.1.1 route: ifIndex=$($fr[0].InterfaceIndex) $($fr[0].InterfaceAlias)")
    } catch { $r.Add("1.1.1.1 route: Find-NetRoute failed: $($_.Exception.Message)") }

    $r.Add("--- ping 1.1.1.1 ---")
    $ping = & ping -n 2 -w 4000 1.1.1.1 2>&1 | Out-String
    $ttlMatch = [regex]::Match($ping, 'TTL[=:]?\s*(\d+)')
    if ($ttlMatch.Success) { $r.Add("ping TTL=$($ttlMatch.Groups[1].Value)") } else { $r.Add("ping: no TTL found ($($ping -replace "`r?`n", ' '))") }

    $r.Add("--- exit IP (ipify, forced IPv4) ---")
    $r.Add("ipify: $(curl.exe -4 -s --max-time 20 https://api.ipify.org)")

    $r.Add("--- 1.1.1.1/cdn-cgi/trace ---")
    $trace = curl.exe -4 -sk --max-time 20 https://1.1.1.1/cdn-cgi/trace
    $r.Add("trace ip: $($trace -split "`n" | Select-String '^ip=')")

    $r.Add("--- DNS resolve example.com ---")
    $d = Resolve-DnsName example.com -Type A -ErrorAction SilentlyContinue | Where-Object IPAddress | Select-Object -First 1
    if ($d) { $r.Add("example.com: $($d.IPAddress)") } else { $r.Add("example.com: resolve failed") }

    $r.Add("--- client UDP socket (must point to 2.26.197.80) ---")
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        $owner = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        if ($owner -and $owner.ProcessName -eq 'trn') {
            $r.Add("udp: $($_.LocalAddress):$($_.LocalPort) (pid $($_.OwningProcess))")
        }
    }
    # ------- КОНЕЦ ПРОВЕРОК -------

    $r.Add("--- waiting for session end ---")
    Wait-Process -Id $p.Id -Timeout 60 -ErrorAction SilentlyContinue
    if (-not $p.HasExited) {
        Start-Sleep -Seconds 210
        if (-not $p.HasExited) { $r.Add("trn still running after wait, killing"); Stop-Process -Id $p.Id -Force }
    }
    if ($p.HasExited) { $r.Add("trn exit code: $($p.ExitCode)") }

    Start-Sleep -Seconds 3
    $r.Add("--- POST-SESSION state ---")
    $trnNow = Get-NetAdapter -Name 'TRN' -ErrorAction SilentlyContinue
    $r.Add("TRN adapter now: $(if ($trnNow) { $trnNow.Status } else { 'GONE (ok)' })")
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
        $r.Add("route now: ifIndex=$($_.ifIndex) nexthop=$($_.NextHop) $($_.InterfaceAlias)")
    }
    $r.Add("direct ipify now: $(curl.exe -4 -s --max-time 15 https://api.ipify.org)")
} finally {
    "=== END $(Get-Date -Format o) ===" | Out-File $log -Append -Encoding utf8
    $r | Set-Content $report -Encoding utf8
    $r | Out-String | Out-File $log -Append -Encoding utf8
}