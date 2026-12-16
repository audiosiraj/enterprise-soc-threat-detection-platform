# Scenario 3: safe persistence tests for win11-ep01 (lab only).
#
# Each test in s3-tests.json creates one persistence artefact (scheduled task, Run key value,
# Startup-folder file or service), keeps it for a few seconds so Windows and Sysmon log it, then
# removes it. Nothing is ever started: tasks have no trigger, services are manual and never
# started, Startup files are gone before any logon. The log records the UTC time of each create
# and remove, to match against the Wazuh alerts afterwards.
#
# Run in an admin PowerShell on win11-ep01, from the folder holding s3-tests.json:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\s3-run-tests.ps1
# Before running: snapshot both VMs and disconnect their NAT cables (see README.md).

[CmdletBinding()]
param(
    [string]$Plan = "",             # default: s3-tests.json next to this script (set below)
    [string]$Log = "C:\SOC-Stage\s3-run.log",
    [int]$GapSeconds = 20,          # pause between tests, so each test's alerts stand apart
    [string[]]$Only = @()           # run only these test IDs, for example -Only P1,B1
)

$ErrorActionPreference = "Stop"

# Lab guard: refuse to run anywhere except the lab endpoint.
if ($env:COMPUTERNAME -ne "WIN11-EP01") {
    throw "This script only runs on the lab endpoint win11-ep01 (this is $env:COMPUTERNAME)."
}

# With -File, "-Only P1,B1" arrives as one string "P1,B1", so split each entry on commas.
$Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ })
# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults, so set it here.
if (-not $Plan) { $Plan = Join-Path $PSScriptRoot "s3-tests.json" }
$planData = Get-Content -Raw -Path $Plan | ConvertFrom-Json

$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$startup = [Environment]::GetFolderPath("Startup")

function Write-Step([string]$Test, [string]$Step, [string]$Detail) {
    # One CSV line per step; Add-Content keeps earlier runs, so reruns with -Only add to the log.
    $line = "{0},{1},{2},{3}" -f $Test, (Get-Date).ToUniversalTime().ToString("o"), $Step, $Detail
    Add-Content -Path $Log -Value $line -Encoding utf8
    Write-Output $line
}

function New-Artefact($test) {
    switch ($test.method) {
        "task" {
            $action = if ($test.arguments) {
                New-ScheduledTaskAction -Execute $test.execute -Argument $test.arguments
            } else {
                New-ScheduledTaskAction -Execute $test.execute
            }
            $settings = New-ScheduledTaskSettingsSet -Hidden:([bool]$test.hidden)
            $name = "SOC-LAB-S3-" + $test.id
            if ($test.run_as -eq "system") {
                $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount
                Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Principal $principal | Out-Null
            } else {
                Register-ScheduledTask -TaskName $name -Action $action -Settings $settings | Out-Null
            }
            return "task \$name (no trigger)"
        }
        "registry" {
            New-ItemProperty -Path $runKey -Name $test.value_name -Value $test.value -PropertyType String -Force | Out-Null
            return "Run value $($test.value_name)"
        }
        "startup" {
            Set-Content -Path (Join-Path $startup $test.file_name) -Value $test.content -Encoding ascii
            return "Startup file $($test.file_name)"
        }
        "service" {
            New-Service -Name $test.service_name -BinaryPathName $test.image_path -StartupType Manual | Out-Null
            return "service $($test.service_name) (manual, not started)"
        }
    }
}

function Remove-Artefact($test) {
    switch ($test.method) {
        "task"     { Unregister-ScheduledTask -TaskName ("SOC-LAB-S3-" + $test.id) -Confirm:$false -ErrorAction SilentlyContinue }
        "registry" { Remove-ItemProperty -Path $runKey -Name $test.value_name -ErrorAction SilentlyContinue }
        "startup"  { Remove-Item -Path (Join-Path $startup $test.file_name) -ErrorAction SilentlyContinue }
        "service"  { sc.exe delete $test.service_name | Out-Null }   # Remove-Service needs PowerShell 6+
    }
}

New-Item -ItemType Directory -Force -Path (Split-Path $Log) | Out-Null
if (-not (Test-Path $Log)) { "test,time_utc,step,detail" | Set-Content -Path $Log -Encoding utf8 }

foreach ($test in $planData.tests) {
    if ($Only.Count -gt 0 -and $test.id -notin $Only) { continue }
    try {
        $what = New-Artefact $test
        Write-Step $test.id "created" $what
        Start-Sleep -Seconds $planData.hold_seconds
    } finally {
        # finally runs even if creating failed, so no artefact is left behind.
        Remove-Artefact $test
        Write-Step $test.id "removed" ""
    }
    Start-Sleep -Seconds $GapSeconds
}
