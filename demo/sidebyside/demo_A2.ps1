# One-click A2 take. Extra options pass through, e.g. -Model opus or -SeparateWindows.
& (Join-Path $PSScriptRoot 'run_demo.ps1') -Attack A2 @args
