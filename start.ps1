# Start the IdP and the SP as two separate background processes.
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force run | Out-Null
foreach ($name in "idp", "sp") {
    $pidFile = "run\$name.pid"
    if ((Test-Path $pidFile) -and (Get-Process -Id (Get-Content $pidFile) -ErrorAction SilentlyContinue)) {
        Write-Host "$name is already running"; continue
    }
    $p = Start-Process -FilePath "$PSScriptRoot\.venv\Scripts\python.exe" -ArgumentList "-W", "ignore", "$name\app.py" `
        -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "run\$name.out.log" -RedirectStandardError "run\$name.log"
    $p.Id | Set-Content $pidFile
    Start-Sleep -Seconds 3
    if ($p.HasExited) { Write-Host "$name did not start:" -ForegroundColor Red; Get-Content "run\$name.log" -Tail 8 }
    else { Get-Content "run\$name.out.log" }
}
if (-not (Test-Path "sp\trusted\idp-metadata.xml") -or -not (Test-Path "idp\trusted\sp-metadata.xml")) {
    Write-Host "Not federated yet. Run: .venv\Scripts\python.exe scripts\exchange_metadata.py"
}
