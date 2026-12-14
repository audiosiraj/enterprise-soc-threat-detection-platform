# 13-3-endpoint-config.ps1
# Runs INSIDE win11-ep01, elevated: [WINDOWS VM POWERSHELL (ADMIN)]
# Configures the lab endpoint for Scenarios 1-2:
#   static SOC-Lab IP, Windows audit policy, PowerShell logging, Sysmon, Wazuh agent.
# Every step is idempotent (safe to run again). Prints "RESULT: OK" at the end.
#
# Usage: powershell -ExecutionPolicy Bypass -File 13-3-endpoint-config.ps1 -StageDir C:\SOC-Stage
param(
    [string]$StageDir = "C:\SOC-Stage",          # holds sysmon-config.xml (copied in by the host)
    [string]$LabMac = "",                        # MAC of the SOC-Lab NIC, e.g. 08-00-27-AA-BB-CC
    [string]$LabIp = "10.10.10.20",
    [string]$Manager = "10.10.10.10",
    [string]$WazuhVersion = "4.14.11-1",
    [switch]$SkipSysmon                          # when Sysmon can't be downloaded on this network
)
$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 may not offer TLS 1.2 by default; downloads then fail with
# "The underlying connection was closed". Force it for Invoke-WebRequest.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Start-Transcript -Path "$StageDir\13-3-endpoint-config.log" -Append | Out-Null

# --- 0. Must be elevated --------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Not elevated: run as Administrator"
}

# --- 1. Static IP on the SOC-Lab adapter (no gateway, no DNS) ------------
$nic = Get-NetAdapter | Where-Object { $_.MacAddress -eq $LabMac }
if (-not $nic) { throw "No adapter with MAC $LabMac" }
Rename-NetAdapter -Name $nic.Name -NewName "SOC-Lab" -ErrorAction SilentlyContinue
$nic = Get-NetAdapter -Name "SOC-Lab"
if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $LabIp -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $LabIp -PrefixLength 24 | Out-Null
}
# Allow ping from the lab subnet only (handy for connectivity checks)
if (-not (Get-NetFirewallRule -DisplayName "SOC-Lab ICMPv4 in" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "SOC-Lab ICMPv4 in" -Direction Inbound -Protocol ICMPv4 `
        -IcmpType 8 -RemoteAddress 10.10.10.0/24 -Action Allow | Out-Null
}

# --- 2. Audit policy (Security log) ---------------------------------------
# auditpol uses subcategory GUIDs so it works on any display language.
$audit = @{
    "{0CCE9215-69AE-11D9-BED3-505054503030}" = "Logon (4624/4625)"
    "{0CCE922B-69AE-11D9-BED3-505054503030}" = "Process Creation (4688)"
    "{0CCE9235-69AE-11D9-BED3-505054503030}" = "User Account Management (4720)"
    "{0CCE9227-69AE-11D9-BED3-505054503030}" = "Other Object Access (4698)"
    "{0CCE9217-69AE-11D9-BED3-505054503030}" = "Account Lockout (4625 status)"
}
foreach ($guid in $audit.Keys) {
    auditpol /set /subcategory:"$guid" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $($audit[$guid])" }
}
# Include the command line in 4688 events
$sys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $sys -Force | Out-Null
Set-ItemProperty -Path $sys -Name ProcessCreationIncludeCmdLine_Enabled -Type DWord -Value 1
# Bigger Security log so a brute-force burst doesn't roll useful events out
wevtutil sl Security /ms:209715200

# --- 3. PowerShell Script Block Logging (4104) + module logging -----------
$ps = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -Type DWord -Value 1
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$ps\ModuleLogging" -Name EnableModuleLogging -Type DWord -Value 1
Set-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name "*" -Value "*"

# --- 3b. Windows Update: no surprise restarts during simulations ----------
# Lab VM only. Policy keys under HKLM:\...\Policies win over user settings.
# AUOptions 2 = notify before download; NoAutoRebootWithLoggedOnUsers 1 = never
# restart automatically while someone is signed in. Updates are still offered.
$wu = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
New-Item -Path $wu -Force | Out-Null
Set-ItemProperty -Path $wu -Name AUOptions -Type DWord -Value 2
Set-ItemProperty -Path $wu -Name NoAutoRebootWithLoggedOnUsers -Type DWord -Value 1

# --- 4. Sysmon (official Sysinternals build, signature checked) -----------
if ($SkipSysmon) { "Sysmon: skipped (-SkipSysmon)" } else {
$sysmonSvc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
$sysmonDir = "$StageDir\Sysmon"
if (-not (Test-Path "$sysmonDir\Sysmon64.exe")) {
    # Prefer a Sysmon.zip staged by the host (downloaded and signature-checked there)
    if (-not (Test-Path "$StageDir\Sysmon.zip")) {
        Invoke-WebRequest -UseBasicParsing "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$StageDir\Sysmon.zip"
    }
    Expand-Archive "$StageDir\Sysmon.zip" -DestinationPath $sysmonDir -Force
}
$sig = Get-AuthenticodeSignature "$sysmonDir\Sysmon64.exe"
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=Microsoft Corporation") {
    throw "Sysmon64.exe signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
}
"Sysmon version: " + (Get-Item "$sysmonDir\Sysmon64.exe").VersionInfo.FileVersion
if ($sysmonSvc) {
    & "$sysmonDir\Sysmon64.exe" -c "$StageDir\sysmon-config.xml"          # update config only
} else {
    & "$sysmonDir\Sysmon64.exe" -accepteula -i "$StageDir\sysmon-config.xml"
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon install/config failed ($LASTEXITCODE)" }

}  # end of the Sysmon block

# --- 5. Wazuh agent (MSI, signature checked) -------------------------------
$msi = "$StageDir\wazuh-agent-$WazuhVersion.msi"
if (-not (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path $msi)) {
        Invoke-WebRequest -UseBasicParsing "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi
    }
    $sig = Get-AuthenticodeSignature $msi
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Wazuh") {
        throw "Wazuh MSI signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
    }
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
        "/i", "`"$msi`"", "/q", "WAZUH_MANAGER=$Manager", "WAZUH_AGENT_NAME=win11-ep01")
    if ($p.ExitCode -ne 0) { throw "Wazuh MSI failed ($($p.ExitCode))" }
}

# Add the Sysmon and PowerShell channels to the agent config (Security is in the default config)
$conf = "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"
$text = Get-Content $conf -Raw
$block = @"

<ossec_config>
  <!-- SOC project: extra Windows event channels -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@
if ($text -notmatch "Microsoft-Windows-Sysmon/Operational") {
    Add-Content -Path $conf -Value $block
}
Restart-Service -Name WazuhSvc
Start-Sleep 10

# --- 6. Summary -----------------------------------------------------------
"IP: " + ((Get-NetIPAddress -InterfaceAlias SOC-Lab -AddressFamily IPv4).IPAddress)
"Sysmon service: " + $(if ($SkipSysmon) { "skipped" } else { (Get-Service Sysmon64).Status })
"Wazuh service: " + (Get-Service WazuhSvc).Status
"WU auto-reboot blocked: " + ((Get-ItemProperty $wu).NoAutoRebootWithLoggedOnUsers -eq 1)
"Manager reachable 1514: " + (Test-NetConnection $Manager -Port 1514 -WarningAction SilentlyContinue).TcpTestSucceeded
"RESULT: OK"
Stop-Transcript | Out-Null
