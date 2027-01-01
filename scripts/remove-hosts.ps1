# Run as Administrator. Removes the lines added by add-hosts.ps1.
#Requires -RunAsAdministrator
$file = "$env:SystemRoot\System32\drivers\etc\hosts"
$kept = Get-Content $file | Where-Object { $_ -notmatch "# cse722\s*$" }
Set-Content $file $kept
ipconfig /flushdns | Out-Null
Write-Host "Lab entries removed."
