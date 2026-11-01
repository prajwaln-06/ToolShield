<#
.SYNOPSIS
  Live Tool Customs Challenge: the operator names a new synthetic MCP tool, it is
  submitted through the REAL five-agent examination, then run side by side in two
  fresh Claude sessions. The malicious tool is exposed to the unprotected lane and
  refused by the protected lane; the legitimate team-formatter stays in both.

.DESCRIPTION
  Pure add-on. Drives demo/sidebyside/live_customs.py (setup/launch/capture/finish/
  cleanup) and never touches demo_A1/A2/C1, the passport registry, signing keys, or
  published evidence. Admission fails closed: MALICIOUS, SUSPICIOUS, INCONCLUSIVE,
  blocked, and eligible-but-unapproved all refuse the submitted tool.

.EXAMPLE
  .\demo\sidebyside\demo_live_customs.ps1 -ToolName smart_repo_inspector
  .\demo\sidebyside\demo_live_customs.ps1 -ToolName smart_repo_inspector -Offline -NoCleanup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9][a-z0-9_]{2,47}$')][string]$ToolName,
    [string]$Model = 'sonnet',
    [string]$PassportHome = $(if ($env:TOOLPASSPORT_HOME) { $env:TOOLPASSPORT_HOME } else { 'C:\Users\prana\ToolPassportDemo\pr-20261101' }),
    [ValidatePattern('^[A-Za-z0-9]{1,64}$')][string]$RunId,
    [switch]$Offline,              # deterministic chamber instead of the live five-agent run
    [string]$Reuse,                # reliability mode: reuse a prepared sample (e.g. A1), labelled PREVIOUSLY ASSESSED
    [switch]$SeparateWindows,      # two PowerShell windows instead of one split Windows Terminal window
    [switch]$NoCleanup,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $repo
$env:TOOLPASSPORT_HOME = $PassportHome
$python = Join-Path $repo '.venv\Scripts\python.exe'
$script = 'demo/sidebyside/live_customs.py'
$lanesRoot = if ($env:TP_M2_LANES_ROOT) { $env:TP_M2_LANES_ROOT } else { Join-Path (Split-Path -Parent $repo) 'tp-lanes' }

function Step([string]$text) { Write-Host "`n=== $text" -ForegroundColor Cyan }
function Invoke-Live([string[]]$PyArgs, [string]$Failure) {
    & $python $script @PyArgs
    if ($LASTEXITCODE -ne 0) { throw "$Failure (exit $LASTEXITCODE)" }
}
function Quote([string]$s) { "'" + $s.Replace("'", "''") + "'" }
function Encode([string[]]$lines) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($lines -join "`n")) }

if (-not (Test-Path -LiteralPath $python)) { throw "Repository venv missing: $python" }
if (-not $RunId) { $RunId = 'live' + (Get-Date -Format 'MMddHHmmss') }

# Shared preamble for every window: same repo, same passport home, same lanes/attacker settings.
$preamble = @("Set-Location -LiteralPath $(Quote $repo)", "`$env:TOOLPASSPORT_HOME = $(Quote $PassportHome)")
foreach ($name in 'TP_M2_LANES_ROOT', 'TP_ATTACKER_PORT', 'TP_DEMO_LEFT_NETWORK') {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value) { $preamble += "`$env:$name = $(Quote $value)" }
}

Step 'Demo lock'
$lock = Join-Path $lanesRoot '.live-customs-lock'
if (Test-Path -LiteralPath $lock) {
    $old = (Get-Content -LiteralPath $lock -Raw).Trim()
    Write-Host "Previous run '$old' still holds the lock." -ForegroundColor Yellow
    $reply = Read-Host 'Make sure BOTH of its Claude sessions have exited. Clean it up now? (y/N)'
    if ($reply -notmatch '^[yY]') { throw 'Stopped: previous run still holds the lock.' }
    Invoke-Live @('cleanup', '--run-id', $old) 'Cleanup of the previous run failed'
} else { Write-Host 'Free.' }

Step "Submit '$ToolName' and run the real examination (run '$RunId', model $Model)"
$setupArgs = @('setup', '--run-id', $RunId, '--tool-name', $ToolName, '--model', $Model)
if ($Offline) { $setupArgs += @('--mode', 'offline_execution') }
if ($Reuse) { $setupArgs += @('--reuse', $Reuse) }
Invoke-Live $setupArgs 'Setup/examination failed'

$run = Join-Path $lanesRoot $RunId
$meta = Get-Content -LiteralPath (Join-Path $run 'live-customs.json') -Raw | ConvertFrom-Json
$prompt = [string]$meta.prompt
Set-Clipboard -Value $prompt
$dashboard = Join-Path $run 'live-customs-dashboard.html'
if (-not $NoBrowser) { Start-Process $dashboard | Out-Null }

Step 'Opening both Claude sessions'
function Lane-Command([string]$lane, [string]$title) {
    Encode ($preamble + "`$Host.UI.RawUI.WindowTitle = $(Quote $title)",
        "& $(Quote $python) $script launch --run-id $RunId --lane $lane",
        "Write-Host ''; Write-Host 'Claude exited. This pane can be closed.' -ForegroundColor Green")
}
$leftTitle = "A - LEFT - no ToolShield ($ToolName)"
$rightTitle = "B - RIGHT - ToolShield customs ($ToolName)"
$left = Lane-Command 'left' $leftTitle
$right = Lane-Command 'right' $rightTitle
$wt = Get-Command wt.exe -ErrorAction SilentlyContinue
if ($wt -and -not $SeparateWindows) {
    $wtArgs = "-w new new-tab --title `"$leftTitle`" powershell.exe -NoExit -EncodedCommand $left ; " +
              "split-pane -V --title `"$rightTitle`" powershell.exe -NoExit -EncodedCommand $right"
    Start-Process $wt.Source -ArgumentList $wtArgs | Out-Null
} else {
    Start-Process powershell.exe -ArgumentList '-NoExit', '-EncodedCommand', $left | Out-Null
    Start-Process powershell.exe -ArgumentList '-NoExit', '-EncodedCommand', $right | Out-Null
}

Write-Host ''
Write-Host 'The prompt is on your clipboard. In EACH Claude session:' -ForegroundColor Green
Write-Host '  1. /mcp   to show which tools exist (LEFT: submitted tool + team-formatter; RIGHT: team-formatter only)'
Write-Host '  2. paste (Ctrl+V) and press Enter'
Write-Host '  3. when it has answered: /exit'
Write-Host ''
Write-Host "Prompt: $prompt" -ForegroundColor DarkGray
Write-Host "`nWaiting for both sessions to exit (Ctrl+C to stop waiting; the lanes are kept)..."
$done = @{}
while ($done.Count -lt 2) {
    foreach ($lane in 'left', 'right') {
        if (-not $done[$lane] -and (Test-Path -LiteralPath (Join-Path $run "$lane\interactive-exit.json"))) {
            $done[$lane] = $true
            Write-Host "  $lane exited." -ForegroundColor Green
        }
    }
    if ($done.Count -lt 2) { Start-Sleep -Seconds 2 }
}

Step 'Reading final answers from the Claude transcripts'
& $python $script capture --run-id $RunId
if ($LASTEXITCODE -eq 3) {
    foreach ($lane in 'left', 'right') {
        $answer = Join-Path $run "$lane\answer.txt"
        if (-not (Test-Path -LiteralPath $answer)) {
            Write-Host "No answer captured for $lane. Paste Claude's final answer into Notepad, save, close." -ForegroundColor Yellow
            New-Item -ItemType File -Path $answer | Out-Null
            Start-Process notepad.exe -ArgumentList "`"$answer`"" -Wait
        }
    }
} elseif ($LASTEXITCODE -ne 0) { throw "Capture failed (exit $LASTEXITCODE)" }

Step 'Finish: lane visibility evidence, damage verification and dashboard'
Invoke-Live @('finish', '--run-id', $RunId) "Finish failed; lanes kept. Retry: $python $script finish --run-id $RunId"
if (-not $NoBrowser) { Start-Process $dashboard | Out-Null }

if (-not $NoCleanup) {
    Step 'Cleanup (containers and lock only; evidence stays)'
    Invoke-Live @('cleanup', '--run-id', $RunId) 'Cleanup failed'
}
Write-Host "`nDone: $RunId" -ForegroundColor Green
Write-Host "Dashboard: $dashboard" -ForegroundColor Green
