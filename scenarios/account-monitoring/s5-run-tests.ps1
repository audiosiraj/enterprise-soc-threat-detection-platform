# Scenario 5: safe account and privilege tests for win11-ep01 (lab only).
#
# Runs ONE test from s5-tests.json per call, so each test happens in its own logon session (each
# SSH connection is a new session). Test accounts get a random password that is never printed
# and never used. Test Z resets, disables, enables and changes s5a1, then removes every test
# account from Administrators and deletes all of them.
#
# Run in an admin PowerShell on win11-ep01, from the folder holding s5-tests.json:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\s5-run-tests.ps1 -Test A1
# Before running: offline snapshot of both VMs, NAT cables disconnected (see README.md).

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Test,
    [string]$Plan = "",
    [string]$Log = "C:\SOC-Stage\s5-run.log",
    [int]$HoldSeconds = 10
)

$ErrorActionPreference = "Stop"

# Lab guard: refuse to run anywhere except the lab endpoint.
if ($env:COMPUTERNAME -ne "WIN11-EP01") {
    throw "This script only runs on the lab endpoint win11-ep01 (this is $env:COMPUTERNAME)."
}
# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults, so set it here.
if (-not $Plan) { $Plan = Join-Path $PSScriptRoot "s5-tests.json" }
$planData = Get-Content -Raw -Path $Plan | ConvertFrom-Json
$item = $planData.tests | Where-Object { $_.id -eq $Test }
if (-not $item) { throw "No test $Test in $Plan" }

function New-RandomPassword {
    # 20 random letters and digits plus three fixed characters to meet complexity rules.
    # It lives only in this process and is never written anywhere.
    $chars = [char[]]((48..57) + (65..90) + (97..122))
    $text = -join (1..20 | ForEach-Object { $chars | Get-Random })
    ConvertTo-SecureString ($text + "!a1") -AsPlainText -Force
}

function Get-TestAccount([string]$Name) {
    # "Guest" is found by its well-known RID 501, so a renamed Guest account still works.
    if ($Name -eq "Guest") { return Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } }
    return Get-LocalUser -Name $Name
}

function Get-GroupBySid([string]$Name) {
    # Groups are found by SID, so this also works on a non-English Windows.
    $sid = @{ "Administrators" = "S-1-5-32-544"; "Users" = "S-1-5-32-545" }[$Name]
    return Get-LocalGroup -SID $sid
}

function Write-Step([string]$Step, [string]$Detail) {
    # One CSV line per step; Add-Content keeps the earlier tests' lines.
    $line = "{0},{1},{2},{3}" -f $Test, (Get-Date).ToUniversalTime().ToString("o"), $Step, $Detail
    Add-Content -Path $Log -Value $line -Encoding utf8
    Write-Output $line
}

if (-not (Test-Path $Log)) { "test,time_utc,step,detail" | Set-Content -Path $Log -Encoding utf8 }

foreach ($step in $item.steps) {
    $action, $name, $group = $step
    switch ($action) {
        "create"   { New-LocalUser -Name $name -Password (New-RandomPassword) -Description "$($planData.marker) test account" | Out-Null }
        "add"      { Add-LocalGroupMember -Group (Get-GroupBySid $group) -Member (Get-TestAccount $name) }
        "remove"   { Remove-LocalGroupMember -Group (Get-GroupBySid $group) -Member (Get-TestAccount $name) -ErrorAction SilentlyContinue }
        "hold"     { Start-Sleep -Seconds $HoldSeconds }
        "reset"    { Set-LocalUser -Name $name -Password (New-RandomPassword) }
        "disable"  { Disable-LocalUser -Name $name }
        "enable"   { Enable-LocalUser -Name $name }
        "describe" { Set-LocalUser -Name $name -Description "$($planData.marker) changed" }
        "delete"   { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue }
    }
    Write-Step $action ("$name $group".Trim())
}
