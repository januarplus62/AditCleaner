<#
  Adit Cleaner — release build.
  Requirements (Windows 11 x64):
    - .NET 10 SDK            https://dotnet.microsoft.com/download/dotnet/10.0
    - NSIS 3 (optional, for AditCleanerSetup.exe)   winget install NSIS.NSIS   (or: choco install nsis)

  Usage:  powershell -ExecutionPolicy Bypass -File .\build.ps1 [-SkipInstaller]
  Output: publish\AditCleaner.exe   (self-contained single file)
          dist\AditCleanerSetup.exe (installer)
#>
param([switch]$SkipInstaller)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

Write-Host "== 1/4 Restore & build ==" -ForegroundColor Cyan
dotnet build AditCleaner.sln -c Release
if ($LASTEXITCODE -ne 0) { throw "Build failed" }

Write-Host "== 2/4 Self-test (engine) ==" -ForegroundColor Cyan
dotnet run -c Release --no-build --project tests\AditCleaner.SelfTest
if ($LASTEXITCODE -ne 0) { throw "Self-test failed — not publishing." }

Write-Host "== 3/4 Publish self-contained AditCleaner.exe ==" -ForegroundColor Cyan
if (Test-Path publish) { Remove-Item publish -Recurse -Force }
dotnet publish src\AditCleaner.App\AditCleaner.App.csproj -c Release -r win-x64 -o publish
if ($LASTEXITCODE -ne 0) { throw "Publish failed" }
if (-not (Test-Path publish\AditCleaner.exe)) { throw "publish\AditCleaner.exe was not produced" }
Get-Item publish\AditCleaner.exe | Format-Table Name, Length, LastWriteTime

if ($SkipInstaller) { return }

Write-Host "== 4/4 Installer (NSIS) ==" -ForegroundColor Cyan
$makensis = @("${env:ProgramFiles(x86)}\NSIS\makensis.exe", "$env:ProgramFiles\NSIS\makensis.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $makensis) { $makensis = (Get-Command makensis -ErrorAction SilentlyContinue).Source }
if (-not $makensis) { Write-Warning "NSIS not found — skipping installer. Install it (winget install NSIS.NSIS) or run with -SkipInstaller."; return }
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
New-Item -ItemType Directory -Force dist | Out-Null
& $makensis -V2 "-DVERSION=$version" installer\AditCleaner.nsi
if ($LASTEXITCODE -ne 0) { throw "Installer build failed" }
Get-Item dist\AditCleanerSetup.exe | Format-Table Name, Length, LastWriteTime
Write-Host "Done." -ForegroundColor Green
