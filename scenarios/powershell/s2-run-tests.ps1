# Scenario 2: safe PowerShell tests for win11-ep01 (lab only).
#
# Runs each test in s2-tests.json as a new powershell.exe process, so Sysmon 1, Security 4688
# and PowerShell 4104 record it the way they would record a real attack. Every payload only
# prints a SOC-LAB-S2 marker. Writes a log with the UTC start time and process ID of each test,
# to match against the Wazuh alerts afterwards.
#
# Run in an admin PowerShell on win11-ep01, from the folder holding s2-tests.json:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\s2-run-tests.ps1
# Before running: snapshot both VMs, disconnect their NAT cables, and start the lab web server on
# soc-server (see README.md). Defender stays on; if it blocks a test, record that as a result.

[CmdletBinding()]
param(
    [string]$Plan = "",             # default: s2-tests.json next to this script (set below)
    [string]$Log = "C:\SOC-Stage\s2-run.log",
    [int]$GapSeconds = 20,          # pause between tests, so each test's alerts stand apart
    [string[]]$Only = @()           # run only these test IDs, for example -Only T2,B2
)

$ErrorActionPreference = "Stop"

# Lab guard: refuse to run anywhere except the lab endpoint.
if ($env:COMPUTERNAME -ne "WIN11-EP01") {
    throw "This script only runs on the lab endpoint win11-ep01 (this is $env:COMPUTERNAME)."
}

# With -File, "-Only B1,B2" arrives as one string "B1,B2", so split each entry on commas.
$Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ })

# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults, so set it here.
if (-not $Plan) { $Plan = Join-Path $PSScriptRoot "s2-tests.json" }
# PowerShell names ignore case: $plan would be the [string] parameter $Plan, so use $planData.
$planData = Get-Content -Raw -Path $Plan | ConvertFrom-Json
$powershell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

function Get-EncodedCommand([string]$Text) {
    # -EncodedCommand takes Base64 of UTF-16LE text ("Unicode" in .NET).
    [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Text))
}

function Join-Arguments([string[]]$Arguments) {
    # One command-line string: an argument with spaces is wrapped in double quotes.
    # The plan's commands contain no double quotes, so no escaping is needed.
    ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join " "
}

New-Item -ItemType Directory -Force -Path (Split-Path $Log) | Out-Null
"test,start_utc,pid,exit_code,output" | Set-Content -Path $Log -Encoding utf8

foreach ($test in $planData.tests) {
    if ($Only.Count -gt 0 -and $test.id -notin $Only) { continue }

    $arguments = foreach ($arg in $test.args) {
        $value = $arg.Replace("{PAYLOAD_URL}", $planData.payload_url)
        if ($value -eq "{ENCODED}") { $value = Get-EncodedCommand $test.encode }
        $value
    }

    # ProcessStartInfo starts the process with exactly this command line and captures its output.
    $info = New-Object System.Diagnostics.ProcessStartInfo
    if ($test.parent -eq "cmd") {
        # cmd.exe starts PowerShell, so the PowerShell process has cmd.exe as its parent.
        $info.FileName = "$env:SystemRoot\System32\cmd.exe"
        $info.Arguments = "/c `"$powershell`" " + (Join-Arguments $arguments)
    } else {
        # This script's own powershell.exe is the parent.
        $info.FileName = $powershell
        $info.Arguments = Join-Arguments $arguments
    }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true

    $start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $process = [System.Diagnostics.Process]::Start($info)
    $output = $process.StandardOutput.ReadToEnd() + $process.StandardError.ReadToEnd()
    $process.WaitForExit()

    $firstLine = (($output -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1) -replace ",", ";"
    "$($test.id),$start,$($process.Id),$($process.ExitCode),$firstLine" | Add-Content -Path $Log -Encoding utf8
    Write-Output ("{0} {1} pid={2} exit={3}: {4}" -f $test.id, $start, $process.Id, $process.ExitCode, $firstLine)

    Start-Sleep -Seconds $GapSeconds
}

Remove-Item -Path "$env:TEMP\s2-b2.txt" -ErrorAction SilentlyContinue  # B2's downloaded copy
Write-Output "Log: $Log"
