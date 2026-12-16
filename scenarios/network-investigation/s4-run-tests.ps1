# Scenario 4 (network) test runner. Runs ONE test per call on win11-ep01 only:
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\SOC-Stage\s4-run-tests.ps1 -Test N1
# Every connection goes to soc-server on the isolated SOC-Lab network. 203.0.113.10 (TEST-NET-3,
# documentation only) is a temporary second address of soc-server, reached by a host route
# that SETUP adds and CLEANUP removes. Nothing is downloaded and run; replies are "ok".
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('SETUP', 'N1', 'N2', 'N3', 'N4', 'N5', 'N6', 'B1', 'CLEANUP')]
    [string]$Test,
    # Seconds the test process stays alive after its last connection. Sysmon drops network
    # events of processes that exit before it handles them (found in the 2026-12-16 run).
    [int]$Linger = 0
)
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ne 'WIN11-EP01') { throw "Refusing to run on $env:COMPUTERNAME: lab endpoint win11-ep01 only." }

$Stage = 'C:\SOC-Stage'
$Log = Join-Path $Stage 's4-run.log'
$Vbs = Join-Path $Stage 's4-get.vbs'
$Server = '10.10.10.10'
$External = '203.0.113.10'

function Write-Step([string]$Action, [string]$Detail = '') {
    # One CSV line per step, UTC time, to the console and the run log.
    $line = '{0},{1},{2},{3}' -f $Test, (Get-Date).ToUniversalTime().ToString('o'), $Action, $Detail
    $line
    Add-Content -Path $Log -Value $line
}

function Connect-Port([string]$Ip, [int]$Port) {
    # One TCP connection from THIS PowerShell process; closed straight away.
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($Ip, $Port)
        [void]$task.Wait(2000)
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Invoke-CscriptGet([string]$Url, [int]$Count, [int]$GapSeconds) {
    # cscript (a script host) makes the requests, so Sysmon logs cscript.exe as the image.
    # "Connection: close" forces a new TCP connection for every request.
    $script = @'
Dim url, n, gap, i, x
url = WScript.Arguments(0) : n = CInt(WScript.Arguments(1)) : gap = CInt(WScript.Arguments(2))
linger = CInt(WScript.Arguments(3))
For i = 1 To n
  Set x = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  x.setTimeouts 3000, 3000, 3000, 3000
  On Error Resume Next
  x.open "GET", url, False
  x.setRequestHeader "Connection", "close"
  x.send
  WScript.Echo i & " err=" & Err.Number & " status=" & x.status
  Err.Clear
  On Error GoTo 0
  Set x = Nothing
  If i < n Then WScript.Sleep gap * 1000
Next
WScript.Sleep linger * 1000
'@
    Set-Content -Path $Vbs -Value $script -Encoding ASCII
    & cscript.exe //NoLogo $Vbs $Url $Count $GapSeconds $Linger
}

switch ($Test) {
    'SETUP' {
        route.exe add $External mask 255.255.255.255 $Server | Out-Null
        Write-Step 'route-add' "$External via $Server"
        # With NAT unplugged there is no DNS server, so Windows sends no query and Sysmon logs
        # no event 22. soc-server runs no DNS service: the query goes out and times out in the lab.
        Set-DnsClientServerAddress -InterfaceAlias 'SOC-Lab' -ServerAddresses $Server
        Write-Step 'dns-server' "SOC-Lab -> $Server"
    }
    'N1' { Write-Step 'cscript-get' "http://${Server}:8080/n1"; Invoke-CscriptGet "http://${Server}:8080/n1" 1 0 }
    'N2' { Write-Step 'cscript-dns' 'n4-lab-test.example'; Invoke-CscriptGet 'http://n4-lab-test.example:8080/n2' 1 0 }
    'N3' { Write-Step 'ps-connect' "${External}:443"; "connected=" + (Connect-Port $External 443); Start-Sleep -Seconds $Linger }
    'N4' { Write-Step 'cscript-get' "http://${External}:8080/n4"; Invoke-CscriptGet "http://${External}:8080/n4" 1 0 }
    'N5' { Write-Step 'cscript-beacon' "http://${Server}:8080/n5 x7 every 12 s"; Invoke-CscriptGet "http://${Server}:8080/n5" 7 12; Write-Step 'beacon-end' }
    'N6' {
        Write-Step 'ps-scan' "$Server ports 20001-20020"
        $open = 0
        foreach ($port in 20001..20020) { if (Connect-Port $Server $port) { $open++ }; Start-Sleep -Milliseconds 300 }
        Write-Step 'scan-end' "connected=$open/20"
        Start-Sleep -Seconds $Linger
    }
    'B1' {
        Write-Step 'ps-connect-few' "$Server ports 20001-20010"
        $open = 0
        foreach ($port in 20001..20010) { if (Connect-Port $Server $port) { $open++ }; Start-Sleep -Milliseconds 300 }
        Write-Step 'few-end' "connected=$open/10"
        Start-Sleep -Seconds $Linger
    }
    'CLEANUP' {
        route.exe delete $External | Out-Null
        Set-DnsClientServerAddress -InterfaceAlias 'SOC-Lab' -ResetServerAddresses
        Remove-Item -Path $Vbs -ErrorAction SilentlyContinue
        $dns = (Get-DnsClientServerAddress -InterfaceAlias 'SOC-Lab' -AddressFamily IPv4).ServerAddresses -join ' '
        Write-Step 'cleanup' ('route left: ' + [bool](route.exe print $External | Select-String $External -Quiet) + "; SOC-Lab DNS: '$dns'")
    }
}
