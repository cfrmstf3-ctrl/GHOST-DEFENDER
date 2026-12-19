# GHOST DEFENDER — Windows Build Script
$ErrorActionPreference = "Stop"

Write-Host "=== Building GHOST DEFENDER (Windows) ===" -ForegroundColor Cyan

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error "Rust/Cargo is not installed. Install from https://rustup.rs/ (MSVC toolchain) and re-run."
    exit 1
}

Write-Host "[1/2] Building Rust User-Mode Engine & CLI (release)..." -ForegroundColor Green
cargo build --release --workspace

Write-Host "[2/2] Windows Kernel Driver (kernel/windows-driver) Notes:" -ForegroundColor Yellow
Write-Host "  - Open Visual Studio 2022 + Windows Driver Kit (WDK 10/11)."
Write-Host "  - Create an Empty WDM/Minifilter KMDF project referencing:"
Write-Host "      kernel/windows-driver/DriverEntry.cpp"
Write-Host "      kernel/windows-driver/Minifilter.cpp"
Write-Host "      kernel/windows-driver/ProcessProtect.cpp"
Write-Host "      kernel/windows-driver/GhostDefender.inf"
Write-Host "  - Link against FltMgr.lib and compile for x64."
Write-Host "  - Test ONLY in a VM with: bcdedit /set testsigning on"

Write-Host "`nDone! Run: .\target\release\ghost-defender.exe status" -ForegroundColor Cyan
