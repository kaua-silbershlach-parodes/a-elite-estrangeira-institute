# Check the Institute release health on Windows.
$ErrorActionPreference = "Stop"

$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "C:\AEliteEstrangeira" }

& (Join-Path $Prefix "bin\a_elite_estrangeira.bat") ping
