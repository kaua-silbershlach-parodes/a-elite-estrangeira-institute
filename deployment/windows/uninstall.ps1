# Remove the Institute release from Windows.
$ErrorActionPreference = "Stop"

$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "C:\AEliteEstrangeira" }

Remove-Item -Recurse -Force $Prefix
Write-Host "Removed $Prefix"
