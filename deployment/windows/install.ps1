# Install the Institute release on Windows.
$ErrorActionPreference = "Stop"

$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "C:\AEliteEstrangeira" }
$Source = Join-Path $PSScriptRoot "..\..\_build\prod\rel\a_elite_estrangeira"

New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
Copy-Item -Recurse -Force (Join-Path $Source "*") $Prefix
Write-Host "Installed to $Prefix"
