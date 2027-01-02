<#
.SYNOPSIS
  Проверяет архив сборки и создаёт modpack.sig для публикации на Google Drive.

.DESCRIPTION
  Приватный ключ остаётся на компьютере подписанта. Скрипт ничего не загружает в интернет.
  После успешной проверки рядом с ZIP появится modpack.sig. Загрузите ZIP и SIG в Drive
  как новые версии двух существующих файлов (не создавайте новые файлы). Подробно:
  docs/DRIVE-HANDOVER.md.

.EXAMPLE
  .\tools\Prepare-DrivePack.ps1 -Zip "C:\Users\me\Downloads\modpack.zip" -Version 4.5.0
#>
param(
  [Parameter(Mandatory = $true)] [string]$Zip,
  [Parameter(Mandatory = $true)] [string]$Version,
  [string]$Key = (Join-Path $env:USERPROFILE ".gorizont-keys\pack-signing.key")
)

$ErrorActionPreference = "Stop"
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Версия должна быть в формате X.Y.Z, например 4.5.0" }
$archive = (Resolve-Path -LiteralPath $Zip).Path
if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) { throw "Не найден ключ подписи: $Key" }

& python (Join-Path $PSScriptRoot "validate-modpack.py") --zip $archive --version $Version
if ($LASTEXITCODE -ne 0) { throw "Архив не прошёл проверку. Подпись не создавалась." }
& python (Join-Path $PSScriptRoot "sign-modpack.py") --zip $archive --key $Key
if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать архив. Проверьте, что установлен пакет cryptography." }

$signature = Join-Path (Split-Path -Parent $archive) "modpack.sig"
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLower()
Write-Host ""
Write-Host "Готово. Загрузите в Google Drive по очереди:"
Write-Host "  1) $archive"
Write-Host "  2) $signature"
Write-Host "Оба файла заменяют СУЩЕСТВУЮЩИЕ версии в Drive (Manage versions), не создавайте новые файлы."
Write-Host "SHA-256 архива: $hash"
Write-Host "Не отправляйте приватный ключ в Drive, GitHub, Discord или чат."
