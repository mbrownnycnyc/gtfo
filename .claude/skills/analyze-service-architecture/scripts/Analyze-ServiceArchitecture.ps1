# Bash twin: analyze-service-architecture.sh (same directory).
<#
.SYNOPSIS
  Report which ARTREKHA/ANTEX/GTFO controls apply, or pass discover/analyze through to the Python script.
.EXAMPLE
  ./Analyze-ServiceArchitecture.ps1 -InputPath manifest.json -Format json
.EXAMPLE
  ./Analyze-ServiceArchitecture.ps1 discover --name lab --host root@docker-host --out manifest.json
#>
param(
  [string]$InputPath,
  [ValidateSet('json', 'markdown')][string]$Format = 'json',
  [string]$Python = $(if ($IsWindows) { 'python' } else { 'python3' }),
  [Parameter(ValueFromRemainingArguments)][string[]]$Rest
)
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'analyze_service_architecture.py'
$argList = if ($InputPath) { @('analyze', '--input', $InputPath, '--format', $Format) } else { @($Rest) }
& $Python -I $script @argList
exit $LASTEXITCODE
