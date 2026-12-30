# Bash twin: build-runbook.sh (same directory).
<#
.SYNOPSIS
  Build one or more GTFO runbooks (Markdown -> diagrams -> HTML -> PDF -> page QA).
.EXAMPLE
  .\Build-Runbook.ps1 -Doc docs\runbooks\lab\RUNBOOK_GTFO.md -PlantUml C:\tools\plantuml.jar
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string[]]$Doc,
  [string]$PlantUml = $env:PLANTUML_JAR,
  [string]$Python,
  [string]$Browser,
  [switch]$Draft
)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
if (-not $Python) { $Python = Join-Path $repoRoot ($IsWindows ? '.venv/Scripts/python.exe' : '.venv/bin/python') }
if (-not (Test-Path $Python)) { throw "Python venv not found at $Python (pass -Python <venv python>)" }
& $Python -I -c 'import markdown, pymdownx' 2>$null
if ($LASTEXITCODE -ne 0) { throw "Missing packages: $Python -m pip install -r $(Join-Path $PSScriptRoot '../requirements.txt')" }

$builder = Join-Path $PSScriptRoot 'build_runbook.py'
foreach ($docPath in $Doc) {
  $argList = @($builder, (Resolve-Path $docPath).Path)
  if ($PlantUml) { $argList += @('--plantuml', $PlantUml) }
  if ($Browser) { $argList += @('--browser', $Browser) }
  if ($Draft) { $argList += '--draft' }
  & $Python -I @argList
  if ($LASTEXITCODE -ne 0) { throw "build failed for $docPath" }
}
