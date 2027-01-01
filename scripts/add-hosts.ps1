# Run as Administrator. Adds the two lab names to the hosts file (a backup is made first).
#Requires -RunAsAdministrator
$file = "$env:SystemRoot\System32\drivers\etc\hosts"
$entries = [ordered]@{ "idp.example.com" = "127.0.0.2"; "sp.example.com" = "127.0.0.3" }
Copy-Item $file "$file.cse722-backup" -Force
$current = Get-Content $file
foreach ($name in $entries.Keys) {
    if ($current -match "^\s*[^#\s]+\s+.*\b$([regex]::Escape($name))\b") { Write-Host "$name is already in the hosts file" }
    else { Add-Content $file "`r`n$($entries[$name]) $name # cse722" -NoNewline; Write-Host "added $($entries[$name]) $name" }
}
Add-Content $file ""
ipconfig /flushdns | Out-Null
