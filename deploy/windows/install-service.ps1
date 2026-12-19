# Registers GHOST DEFENDER as an auto-starting, self-recovering Windows Service (Run as Administrator)
param(
    [string]$BinaryPath = (Resolve-Path ".\target\release\ghost-defender.exe").Path,
    [string]$ConfigPath = (Resolve-Path ".\config\ghost-defender.toml").Path
)

$ErrorActionPreference = "Stop"
$ServiceName = "GhostDefender"

Write-Host "Installing Windows Service '$ServiceName'..." -ForegroundColor Cyan

sc.exe create $ServiceName binPath= "`"$BinaryPath`" --config `"$ConfigPath`" protect" start= auto DisplayName= "Ghost Defender Cybersecurity Shield"
sc.exe description $ServiceName "Cross-platform kernel-assisted EDR, Anti-Ransomware, and Network Shield."
# Auto-restart after 3 seconds on any unexpected failure
sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/3000/restart/5000

Write-Host "Service installed. Start with: sc.exe start $ServiceName" -ForegroundColor Green
