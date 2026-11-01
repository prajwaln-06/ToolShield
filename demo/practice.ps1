<# Practice A1/A2 without Gemini calls, new assessments or approvals.
   Use Setup, Left, Right, Finish, Cleanup in that order. Sessions are interactive.
#>
[CmdletBinding()]
param(
    [ValidateSet('Setup','Left','Right','Finish','Cleanup')][string]$Action = 'Setup',
    [ValidateSet('A1','A2')][string]$Attack = 'A1',
    [string]$Model = 'sonnet',
    [string]$PassportHome = 'C:\Users\prana\ToolPassportDemo\pr-20261101'
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $repo
$env:TOOLPASSPORT_HOME = $PassportHome
$python = Join-Path $repo '.venv\Scripts\python.exe'
$statePath = Join-Path $repo 'runtime\practice-session.json'
function Invoke-PracticePython {
    param([string[]]$Arguments)
    & $python @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Demo command failed (exit $LASTEXITCODE). Stop here; evidence is preserved." }
}
if ($Action -eq 'Setup') {
    $id = 'practice' + $Attack + (Get-Date -Format 'MMddHHmmssfff')
    Invoke-PracticePython -Arguments @('demo/sidebyside/interactive.py','setup','--attack',$Attack,'--run-id',$id,'--model',$Model)
    New-Item -ItemType Directory -Force -Path (Split-Path $statePath) | Out-Null
    @{ run_id=$id; attack=$Attack; passport_home=$PassportHome } | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding utf8
    Write-Host "Prepared $id. Run this script -Action Left and -Action Right in two separate PowerShell windows."
    Write-Host 'Dashboard: http://127.0.0.1:8800/#sidebyside'
    return
}
if (-not (Test-Path -LiteralPath $statePath)) { throw 'Run -Action Setup first.' }
$session = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$env:TOOLPASSPORT_HOME = $session.passport_home
$id = $session.run_id
switch ($Action) {
    'Left' { Invoke-PracticePython -Arguments @('demo/sidebyside/interactive.py','launch','--run-id',$id,'--lane','left') }
    'Right' { Invoke-PracticePython -Arguments @('demo/sidebyside/interactive.py','launch','--run-id',$id,'--lane','right') }
    'Finish' {
        Write-Host 'Both Claude sessions must exit normally first. Copy final answers to the answer.txt paths printed by their launchers for task checks.'
        Invoke-PracticePython -Arguments @('demo/sidebyside/interactive.py','finish','--run-id',$id)
        Write-Host "Dashboard: Side by side -> Load evidence: $id"
    }
    'Cleanup' {
        $lanesRoot = if ($env:TP_M2_LANES_ROOT) { $env:TP_M2_LANES_ROOT } else { Join-Path (Split-Path $repo) 'tp-lanes' }
        foreach ($side in @('left','right')) {
            $lanePath = Join-Path (Join-Path $lanesRoot $id) $side
            if ((Test-Path -LiteralPath (Join-Path $lanePath 'interactive-start.json')) -and
                -not (Test-Path -LiteralPath (Join-Path $lanePath 'interactive-exit.json'))) {
                throw "$side has no exit receipt. Exit Claude and wait for PowerShell; no running-session lock will be cleared."
            }
        }
        Invoke-PracticePython -Arguments @('demo/sidebyside/interactive.py','cleanup','--run-id',$id)
        Write-Host 'Evidence, keys and passports preserved. Use Setup again for a fresh practice.'
    }
}
