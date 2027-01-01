# One-time setup: virtual environment, libraries, test users, keys and certificates.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv .venv } else { python -m venv .venv }
}
& .venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check --only-binary ":all:" -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Installing the libraries failed" }
if (-not (Test-Path "idp\users.json")) { & .venv\Scripts\python.exe scripts\make_users.py }
if (Test-Path "ca\ca.key") { Write-Host "Keys already exist, keeping them." }
else {
    Write-Host "Creating keys and certificates:"
    & .venv\Scripts\python.exe scripts\gen_keys.py
}
Write-Host "Setup finished."
