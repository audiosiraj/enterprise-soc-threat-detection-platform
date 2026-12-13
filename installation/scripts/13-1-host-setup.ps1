# Phase 13.1 - run ELEVATED on the host laptop.
# Upgrades VirtualBox to the pinned version and creates the isolated SOC-Lab host-only adapter
# (10.10.10.1/24, no DHCP server). Safe to re-run: each step is skipped when already done.
# All output goes to a transcript so the non-elevated session can read the result.
param(
    [string]$IsoDir = "C:\SOC-Lab\iso",
    [string]$Log = "C:\SOC-Lab\logs\13-1-host-setup.log",
    [string]$PinnedVersion = "7.2.22",
    [string]$LabIp = "10.10.10.1"
)

Start-Transcript -Path $Log -Append | Out-Null
$ErrorActionPreference = "Stop"
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

try {
    # Never upgrade underneath a running VM (the user's own 'win' VM must not be disturbed).
    $running = & $vb list runningvms
    if ($running) { throw "VMs are running, shut them down first: $running" }

    # 1. Upgrade VirtualBox (silent install of the checksum-verified installer).
    $current = (& $vb --version).Trim()
    if ($current -notlike "$PinnedVersion*") {
        $installer = Join-Path $IsoDir "VirtualBox-$PinnedVersion-175245-Win.exe"
        if (-not (Test-Path $installer)) { throw "Installer not found: $installer" }
        $p = Start-Process $installer -ArgumentList "--silent", "--ignore-reboot" -Wait -PassThru
        "Installer exit code: $($p.ExitCode)"
    }
    "VirtualBox version: " + (& $vb --version)

    # 2. SOC-Lab host-only adapter. Skip if the host already owns the lab address.
    if (Get-NetIPAddress -IPAddress $LabIp -ErrorAction SilentlyContinue) {
        "SOC-Lab adapter already present ($LabIp)"
    } else {
        $out = (& $vb hostonlyif create) -join "`n"
        $out
        if ($out -notmatch "Interface '([^']+)' was successfully created") { throw "Could not parse adapter name" }
        $name = $Matches[1]
        & $vb hostonlyif ipconfig $name --ip $LabIp --netmask 255.255.255.0
        "SOC-Lab adapter: $name"
    }
    "RESULT: OK"
} catch {
    "RESULT: FAILED - $($_.Exception.Message)"
} finally {
    Stop-Transcript | Out-Null
}
