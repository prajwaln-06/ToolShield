# One-click C1 take. Extra options pass through, e.g. -Model opus or -SeparateWindows.
& (Join-Path $PSScriptRoot 'run_demo.ps1') -Attack C1 @args
