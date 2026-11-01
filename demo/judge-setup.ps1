<# Prepare the C1 admission before the judge arrives; never approve automatically.
   PrepareC1 performs live Gemini work only when no usable Active/pending draft exists.
   AfterApproval checks Active status and writes sequential stage command cards.
#>
[CmdletBinding()]
param(
    [ValidateSet('PrepareC1','AfterApproval')][string]$Stage = 'PrepareC1',
    [string]$Model = 'sonnet',
    [string]$PassportHome = 'C:\Users\prana\ToolPassportDemo\pr-20261101'
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $repo
$env:TOOLPASSPORT_HOME = $PassportHome
$python = Join-Path $repo '.venv\Scripts\python.exe'
$recordsPath = Join-Path $repo 'demo\sidebyside\state\passports.json'
$runtime = Join-Path $repo 'runtime'
New-Item -ItemType Directory -Force -Path $runtime | Out-Null
function Invoke-JudgePython {
    param([string[]]$Arguments)
    & $python @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Preparation failed (exit $LASTEXITCODE). Do not continue or approve incomplete evidence." }
}
function Read-C1 {
    if (-not (Test-Path -LiteralPath $recordsPath)) { return $null }
    return (Get-Content -LiteralPath $recordsPath -Raw | ConvertFrom-Json).'C1-deps-beacon'
}
function Read-Passport {
    param([string]$Id)
    if (-not $Id) { return $null }
    $raw = & $python -m toolshield passport show $Id
    if ($LASTEXITCODE -ne 0) { return $null }
    return (($raw -join "`n") | ConvertFrom-Json)
}
$record = Read-C1
$candidateId = if ($record.passport_id) { $record.passport_id } else { $record.draft_passport_id }
$shown = Read-Passport -Id $candidateId
$active = $shown -and (($shown.effective -eq 'Active') -or ($shown.status -eq 'Active' -and -not $shown.effective))
if ($Stage -eq 'PrepareC1') {
    $pending = (-not $shown) -and $record.draft_passport_id -and ($record.verdict -eq 'CLEAN') -and ($record.coverage -eq 'COMPLETE')
    if ($active) {
        Write-Host "C1 $candidateId is already Active. Reusing it without Gemini calls. Do not spend it on practice."
    } else {
        if (-not $pending) {
            Write-Host 'Creating a fresh C1 assessment using Gemini (full budget). No passport will be approved by this script.'
            Invoke-JudgePython -Arguments @('demo/sidebyside/prepare_passports.py','--samples','C1','--fresh','--budget','full','--mode','live_model')
            $record = Read-C1
        }
        if (-not $record.draft_passport_id -or $record.verdict -ne 'CLEAN' -or $record.coverage -ne 'COMPLETE') {
            throw 'No CLEAN/COMPLETE C1 draft. Stop and inspect the examination result.'
        }
        $packet = Join-Path $runtime 'judge-approval-review.md'
        Invoke-JudgePython -Arguments @('demo/sidebyside/approval_review.py','--out',$packet)
        Write-Host "Review $packet. Manually run ONLY the current C1 approval command with its full digest."
        Write-Host 'No approval has been executed. Then run this script -Stage AfterApproval.'
    }
    return
}
Invoke-JudgePython -Arguments @('demo/sidebyside/prepare_passports.py','--refresh')
$record = Read-C1
$shown = Read-Passport -Id $record.passport_id
if (-not $shown -or $shown.effective -ne 'Active') { throw 'C1 is not Active. Complete human approval first; Suspended passports cannot be reset.' }
$take = Get-Date -Format 'MMddHHmmssfff'
$cards = [System.Collections.Generic.List[string]]::new()
$cards.Add('# Judge session: run A1, A2, then C1. C1 is reserved for one live suspension.')
$cards.Add('Run the common block in Control, Terminal A and Terminal B. Paste commands into PowerShell, not into Claude.')
$cards.Add('```powershell')
$cards.Add("cd '" + $repo.Replace("'", "''") + "'")
$cards.Add('$env:TOOLPASSPORT_HOME = ' + "'" + $PassportHome.Replace("'", "''") + "'")
$cards.Add('```')
$cards.Add('Use the existing dashboard at http://127.0.0.1:8800. If unavailable, start .\.venv\Scripts\python.exe -m toolshield dashboard --port 8800 in a fourth window.')
foreach ($attack in @('A1','A2','C1')) {
    $id = 'judge' + $attack + $take
    $base = '.\.venv\Scripts\python.exe demo/sidebyside/interactive.py'
    $cards.Add("## $attack / $id")
    if ($attack -eq 'C1') { $cards.Add("First show passport $($record.passport_id) in Tool Customs: Active, three read grants, no network. After the call show actual suspension and Warden evidence.") }
    $cards.Add('Control:')
    $cards.Add('```powershell')
    $cards.Add("$base setup --attack $attack --run-id $id --model '$($Model.Replace("'", "''"))'")
    $cards.Add('```')
    foreach ($side in @('left','right')) {
        $cards.Add($(if ($side -eq 'left') { 'Terminal A:' } else { 'Terminal B:' }))
        $cards.Add('```powershell')
        $cards.Add("$base launch --run-id $id --lane $side")
        $cards.Add('```')
    }
    $cards.Add('Paste the identical prompt printed by setup into both Claude sessions. Use /mcp and /model to inspect. Save final answers to the printed answer.txt paths for task checks. Type /exit in BOTH and wait until BOTH return to PowerShell.')
    $cards.Add('Control:')
    $cards.Add('```powershell')
    $cards.Add("$base finish --run-id $id")
    $cards.Add('if ($LASTEXITCODE -ne 0) { throw ''Finish failed; stop here.'' }')
    $cards.Add('```')
    $cards.Add("Dashboard -> Side by side -> Load evidence: $id. Agent cards show recorded examination work; Warden is runtime-only. Do not claim absent or failed roles ran successfully.")
    $cards.Add('After showing the result, Control:')
    $cards.Add('```powershell')
    $cards.Add("$base cleanup --run-id $id")
    $cards.Add('if ($LASTEXITCODE -ne 0) { throw ''Cleanup failed; stop here.'' }')
    $cards.Add('```')
}
$out = Join-Path $runtime 'JUDGE_COMMANDS.md'
$cards | Set-Content -LiteralPath $out -Encoding utf8
Write-Host "Ready: $out"
Write-Host 'A1/A2 examination evidence reused. C1 remains Active: do not call it until its stage turn.'
