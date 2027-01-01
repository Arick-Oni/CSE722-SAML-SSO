# Stop the two processes started by start.ps1.
Set-Location $PSScriptRoot
foreach ($name in "idp", "sp") {
    $pidFile = "run\$name.pid"
    if (Test-Path $pidFile) {
        $id = [int](Get-Content $pidFile)
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$id"
        if ($proc -and $proc.CommandLine -like "*$name\app.py*") {
            # the venv launcher starts the real interpreter as a child process
            Get-CimInstance Win32_Process -Filter "ParentProcessId=$id" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
            Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
            Write-Host "$name stopped"
        }
        Remove-Item $pidFile
    }
}
