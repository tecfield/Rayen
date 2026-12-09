<#
.SYNOPSIS
  Runs every Rayen ProVerif scenario and prints a one-line verdict per query.
.PARAMETER ProVerif
  Path to proverif(.exe). Defaults to 'proverif' on PATH.
.EXAMPLE
  .\run-all.ps1 -ProVerif C:\tools\proverif2.05\proverif.exe
#>
param([string]$ProVerif = 'proverif')

$here = $PSScriptRoot
Get-ChildItem $here -Filter '0*.pv' | Sort-Object Name | ForEach-Object {
    Write-Host "=== $($_.Name)" -ForegroundColor Cyan
    $out = & $ProVerif -lib (Join-Path $here 'rayen-common.pvl') $_.FullName 2>&1
    $out | Where-Object { $_ -match '^RESULT' } | ForEach-Object { Write-Host "  $_" }
}
