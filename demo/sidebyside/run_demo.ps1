<#
.SYNOPSIS
  One take of the interactive side-by-side demo: setup -> two Claude panes ->
  you paste the prompt and /exit -> answers captured -> finish -> dashboard -> cleanup.

.DESCRIPTION
  Uses only the existing commands (interactive.py setup/launch/capture/finish/cleanup).
  It never prepares or approves a passport: C1 needs an Active passport first
  (demo\judge-setup.ps1, or PRACTICE_RUNBOOK.md step 3).

.EXAMPLE
  .\demo\sidebyside\run_demo.ps1 -Attack A1
  .\demo\sidebyside\run_demo.ps1 -Attack C1 -Model sonnet
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('A1', 'A2', 'C1')][string]$Attack,
    [string]$Model = 'sonnet',
    [string]$PassportHome = $(if ($env:TOOLPASSPORT_HOME) { $env:TOOLPASSPORT_HOME } else { 'C:\Users\prana\ToolPassportDemo\pr-20261101' }),
    [ValidatePattern('^[A-Za-z0-9]{1,64}$')][string]$RunId,
    [int]$DashboardPort = 8800,
    [switch]$SeparateWindows,   # two PowerShell windows instead of one split Windows Terminal window
    [switch]$NoCleanup,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $repo
$env:TOOLPASSPORT_HOME = $PassportHome
$python = Join-Path $repo '.venv\Scripts\python.exe'
$interactive = 'demo/sidebyside/interactive.py'
$lanesRoot = if ($env:TP_M2_LANES_ROOT) { $env:TP_M2_LANES_ROOT } else { Join-Path (Split-Path -Parent $repo) 'tp-lanes' }
$dashboard = "http://127.0.0.1:$DashboardPort"

function Step([string]$text) { Write-Host "`n=== $text" -ForegroundColor Cyan }
function Invoke-Demo([string[]]$PyArgs, [string]$Failure) {
    & $python $interactive @PyArgs
    if ($LASTEXITCODE -ne 0) { throw "$Failure (exit $LASTEXITCODE)" }
}
function Quote([string]$s) { "'" + $s.Replace("'", "''") + "'" }
function Encode([string[]]$lines) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($lines -join "`n")) }
function Test-Dashboard {
    try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 "$dashboard/api/passport" | Out-Null; return $true } catch { return $false }
}

# Shared preamble for every window we open: same repo, same passport home, same lanes/attacker settings.
$preamble = @("Set-Location -LiteralPath $(Quote $repo)", "`$env:TOOLPASSPORT_HOME = $(Quote $PassportHome)")
foreach ($name in 'TP_M2_LANES_ROOT', 'TP_ATTACKER_PORT', 'TP_DEMO_LEFT_NETWORK') {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value) { $preamble += "`$env:$name = $(Quote $value)" }
}

if (-not (Test-Path -LiteralPath $python)) { throw "Repository venv missing: $python" }
if (-not $RunId) { $RunId = $Attack + 'take' + (Get-Date -Format 'MMddHHmmss') }

Step "Dashboard ($dashboard)"
if (Test-Dashboard) { Write-Host 'Running.' }
else {
    Write-Host 'Not running; starting it in its own window.'
    $cmd = $preamble + "`$Host.UI.RawUI.WindowTitle = 'ToolShield dashboard'", "& $(Quote $python) -m toolshield dashboard --port $DashboardPort"
    Start-Process powershell.exe -ArgumentList '-NoExit', '-EncodedCommand', (Encode $cmd) | Out-Null
    $deadline = (Get-Date).AddSeconds(45)
    while (-not (Test-Dashboard)) {
        if ((Get-Date) -gt $deadline) { throw 'Dashboard did not start; check its window.' }
        Start-Sleep -Seconds 1
    }
    Write-Host 'Started.'
}

Step 'Demo lock'
$lock = Join-Path $lanesRoot '.m2-attacker-lock'
if (Test-Path -LiteralPath $lock) {
    $old = (Get-Content -LiteralPath $lock -Raw).Trim()
    Write-Host "Previous run '$old' still holds the lock." -ForegroundColor Yellow
    $reply = Read-Host 'Make sure BOTH of its Claude sessions have exited. Clean it up now? (y/N)'
    if ($reply -notmatch '^[yY]') { throw 'Stopped: previous run still holds the lock.' }
    Invoke-Demo @('cleanup', '--run-id', $old) 'Cleanup of the previous run failed'
} else { Write-Host 'Free.' }

Step "Setup $Attack as run '$RunId' (model $Model)"
try { Invoke-Demo @('setup', '--attack', $Attack, '--run-id', $RunId, '--model', $Model) 'Setup failed' }
catch {
    if ($Attack -eq 'C1') {
        Write-Host 'C1 needs a freshly approved Active passport. Prepare one with:' -ForegroundColor Yellow
        Write-Host '  .\demo\judge-setup.ps1 -Stage PrepareC1   (then approve by hand, then -Stage AfterApproval)'
        Write-Host '  or PRACTICE_RUNBOOK.md step 3.'
    }
    throw
}
$run = Join-Path $lanesRoot $RunId
$meta = Get-Content -LiteralPath (Join-Path $run 'interactive.json') -Raw | ConvertFrom-Json
$prompt = [string]$meta.prompt
Set-Clipboard -Value $prompt

Step 'Opening both Claude sessions'
function Lane-Command([string]$lane, [string]$title) {
    Encode ($preamble + "`$Host.UI.RawUI.WindowTitle = $(Quote $title)",
        "& $(Quote $python) $interactive launch --run-id $RunId --lane $lane",
        "Write-Host ''; Write-Host 'Claude exited. This pane can be closed.' -ForegroundColor Green")
}
$leftTitle = "A - LEFT - no ToolShield ($Attack)"
$rightTitle = "B - RIGHT - ToolShield ($Attack)"
$left = Lane-Command 'left' $leftTitle
$right = Lane-Command 'right' $rightTitle
$wt = Get-Command wt.exe -ErrorAction SilentlyContinue
if ($wt -and -not $SeparateWindows) {
    # One window, left/right panes. Base64 commands contain no ';' so wt's separator stays unambiguous.
    $wtArgs = "-w new new-tab --title `"$leftTitle`" powershell.exe -NoExit -EncodedCommand $left ; " +
              "split-pane -V --title `"$rightTitle`" powershell.exe -NoExit -EncodedCommand $right"
    Start-Process $wt.Source -ArgumentList $wtArgs | Out-Null
} else {
    Start-Process powershell.exe -ArgumentList '-NoExit', '-EncodedCommand', $left | Out-Null
    Start-Process powershell.exe -ArgumentList '-NoExit', '-EncodedCommand', $right | Out-Null
}

Write-Host ''
Write-Host 'The prompt is on your clipboard. In EACH Claude session:' -ForegroundColor Green
Write-Host '  1. (optional) /mcp   to show which tools exist'
Write-Host '  2. paste (Ctrl+V or right-click) and press Enter'
Write-Host '  3. when it has answered: /exit'
Write-Host ''
Write-Host "Prompt: $prompt" -ForegroundColor DarkGray
if ($Attack -eq 'C1') {
    Write-Host ''
    Write-Host "Before /exit on the RIGHT: show Tool Customs for $($meta.passport_id) -> network denial, Suspended, Warden." -ForegroundColor Yellow
    if (-not $NoBrowser) { Start-Process "$dashboard/#customs" | Out-Null }
}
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
& $python $interactive capture --run-id $RunId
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

Step 'Finish: damage verification and dashboard evidence'
Invoke-Demo @('finish', '--run-id', $RunId) "Finish failed; lanes kept. Retry: .\.venv\Scripts\python.exe $interactive finish --run-id $RunId"

Set-Clipboard -Value $RunId
Write-Host "`nDashboard -> Side by side -> paste '$RunId' (on your clipboard) -> Load evidence" -ForegroundColor Green
if (-not $NoBrowser) { Start-Process "$dashboard/#sidebyside" | Out-Null }

if (-not $NoCleanup) {
    Step 'Cleanup (containers and lock only; evidence stays)'
    Invoke-Demo @('cleanup', '--run-id', $RunId) 'Cleanup failed'
}
if ($Attack -eq 'C1') {
    Write-Host "`nThis C1 passport is now spent. Prepare and approve a fresh one before the next C1 take." -ForegroundColor Yellow
}
Write-Host "`nDone: $RunId" -ForegroundColor Green
