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
$common = Join-Path $here 'rayen-common.pvl'
$hiding = Join-Path $here 'rayen-hiding.pvl'
Get-ChildItem (Join-Path $here '[0-9][0-9]-*.pv') | Sort-Object Name | ForEach-Object {
    Write-Host "=== $($_.Name)" -ForegroundColor Cyan
    # 08 is standalone; 09-12 are biprocesses that need the hiding library too
    $libs = switch -Regex ($_.Name) {
        '^08-'          { @() }
        '^(09|10|11|12)-' { @('-lib', $common, '-lib', $hiding) }
        default         { @('-lib', $common) }
    }
    $out = & $ProVerif @libs $_.FullName 2>&1
    $out | Where-Object { $_ -match '^RESULT' } | ForEach-Object { Write-Host "  $_" }
}
