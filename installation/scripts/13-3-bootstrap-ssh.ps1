# 13-3-bootstrap-ssh.ps1
# Runs ONCE inside win11-ep01 from an elevated PowerShell: [WINDOWS VM POWERSHELL (ADMIN)]
# Gives the host an admin channel into the VM:
#   static SOC-Lab IP 10.10.10.20 + OpenSSH Server, key-only, reachable only from the host 10.10.10.1.
# Why: VBoxManage guestcontrol runs with a UAC-filtered (non-admin) token, so it can't install
# Sysmon or the Wazuh agent. An SSH session for an administrator gets the full admin token.
#
# Usage: powershell -ExecutionPolicy Bypass -File C:\SOC-Stage\13-3-bootstrap-ssh.ps1
param(
    [string]$StageDir = "C:\SOC-Stage",
    [string]$LabMac = "08-00-27-13-FE-CF",   # NIC2 (SOC-Lab) of win11-ep01
    [string]$LabIp = "10.10.10.20",
    [string]$HostIp = "10.10.10.1"
)
$ErrorActionPreference = "Stop"
Start-Transcript -Path "$StageDir\13-3-bootstrap-ssh.log" -Append | Out-Null

# 1. Static IP on the SOC-Lab adapter (no gateway, no DNS: the lab network has no router)
$nic = Get-NetAdapter | Where-Object { $_.MacAddress -eq $LabMac }
if (-not $nic) { throw "No adapter with MAC $LabMac" }
if ($nic.Name -ne "SOC-Lab") { Rename-NetAdapter -Name $nic.Name -NewName "SOC-Lab" }
if (-not (Get-NetIPAddress -InterfaceAlias "SOC-Lab" -IPAddress $LabIp -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceAlias "SOC-Lab" -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias "SOC-Lab" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceAlias "SOC-Lab" -IPAddress $LabIp -PrefixLength 24 | Out-Null
}

# 2. OpenSSH Server. Preferred: Microsoft's signed Win32-OpenSSH MSI, staged by the host after
#    checking its published SHA-256. Fallback: the Windows optional feature, which downloads from
#    Windows Update (on this VM it stalled for 35+ minutes while Windows Update was busy).
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    $msi = Get-ChildItem "$StageDir\OpenSSH-Win64-*.msi" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($msi) {
        $sig = Get-AuthenticodeSignature $msi.FullName
        if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=Microsoft Corporation") {
            throw "OpenSSH MSI signature check failed: $($sig.Status)"
        }
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @("/i", "`"$($msi.FullName)`"", "/qn")
        if ($p.ExitCode -ne 0) { throw "OpenSSH MSI failed ($($p.ExitCode))" }
    } else {
        $cap = Get-WindowsCapability -Online -Name "OpenSSH.Server*"
        Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    }
}
Start-Service sshd          # first start creates C:\ProgramData\ssh\sshd_config and host keys
Stop-Service sshd

# 3. Key-only login. Admin accounts read administrators_authorized_keys (default sshd_config).
$cfg = "C:\ProgramData\ssh\sshd_config"
$text = Get-Content $cfg -Raw
$text = $text -replace '(?m)^#?\s*PasswordAuthentication\s+\w+', 'PasswordAuthentication no'
$text = $text -replace '(?m)^#?\s*PubkeyAuthentication\s+\w+', 'PubkeyAuthentication yes'
Set-Content -Path $cfg -Value $text -Encoding ascii
$keys = "C:\ProgramData\ssh\administrators_authorized_keys"
Copy-Item "$StageDir\lab_ed25519.pub" $keys -Force
# sshd ignores this file unless only Administrators and SYSTEM can access it
icacls.exe $keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null

# 4. PowerShell as the SSH shell (instead of cmd.exe)
New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
    -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

# 5. Firewall: SSH only from the host's SOC-Lab address
Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue | Disable-NetFirewallRule
if (-not (Get-NetFirewallRule -Name "SOC-Lab-SSH-In" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name "SOC-Lab-SSH-In" -DisplayName "SOC-Lab SSH from host" -Direction Inbound `
        -Protocol TCP -LocalPort 22 -RemoteAddress $HostIp -LocalAddress $LabIp -Action Allow | Out-Null
}

Set-Service sshd -StartupType Automatic
Start-Service sshd
"IP: " + (Get-NetIPAddress -InterfaceAlias "SOC-Lab" -AddressFamily IPv4).IPAddress
"sshd: " + (Get-Service sshd).Status
"RESULT: OK"
Stop-Transcript | Out-Null
