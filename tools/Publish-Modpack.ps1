<#
.SYNOPSIS
  Publishes a new signed modpack release through GitHub Actions.

.DESCRIPTION
  The maintainer does not need the signing key: the archive is signed on GitHub by the
  protected environment "modpack-release" (the repository owner approves the run).

  -Source may be a folder with mods/configs/resourcepacks or a .zip with that content.
  -Version is the new pack version, e.g. 4.3.0. It must be newer than the latest pack-* release.
  -DryRun checks building, validation and signing in Actions without publishing a release.

.EXAMPLE
  .\tools\Publish-Modpack.ps1 -Source "E:\GorizontPack" -Version 4.3.0 -Notes "Добавлен мод X, обновлён Y"

.EXAMPLE
  .\tools\Publish-Modpack.ps1 -Source "C:\Users\me\Downloads\sborka.zip" -Version 4.3.1 -DryRun
#>
param(
  [Parameter(Mandatory = $true)] [string]$Source,
  [Parameter(Mandatory = $true)] [string]$Version,
  [string]$Notes = "",
  [string]$LoaderVersion = "266",
  [string]$Repo = "YaroslavPetrushenko/GorizontLauncher",
  [switch]$DryRun,
  [switch]$KeepSourceRelease
)

$ErrorActionPreference = "Stop"
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Версия должна быть в формате X.Y.Z, например 4.3.0" }
$repoRoot = Split-Path -Parent $PSScriptRoot
$zipTool = Join-Path $PSScriptRoot 'New-ModpackZip.ps1'
$validator = Join-Path $PSScriptRoot 'validate-modpack.py'

& gh auth status *> $null
if ($LASTEXITCODE -ne 0) { throw "Нужен GitHub CLI с выполненным 'gh auth login' под аккаунтом с доступом к $Repo" }
& gh api "repos/$Repo" --jq .full_name *> $null
if ($LASTEXITCODE -ne 0) { throw "Нет доступа к репозиторию $Repo" }

$latestTag = & gh api "repos/$Repo/releases?per_page=100" --jq '.[] | select(.tag_name | startswith("pack-")) | .tag_name' | Select-Object -First 1
if ($LASTEXITCODE -ne 0) { throw "Не удалось получить список релизов $Repo" }
if ($latestTag) {
  $latestVersion = $latestTag -replace '^pack-', ''
  if ([version]$Version -le [version]$latestVersion) {
    throw "Версия $Version должна быть выше последней опубликованной $latestVersion. Опубликованные релизы не изменяются."
  }
}

$work = Join-Path $env:TEMP ("gorizont-publish-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
$sourceTag = $null
$published = $false
try {
  $resolved = (Resolve-Path -LiteralPath $Source).Path
  $sourceDir = $resolved
  if (Test-Path -LiteralPath $resolved -PathType Leaf) {
    if ([IO.Path]::GetExtension($resolved) -ine '.zip') { throw "-Source должен быть папкой сборки или .zip архивом" }
    $sourceDir = Join-Path $work 'input'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($resolved, $sourceDir)
  } elseif (-not (Test-Path -LiteralPath $resolved -PathType Container)) {
    throw "Источник не найден: $Source"
  }
  # Accept a zip with one wrapping folder (e.g. "sborka/mods/...") as well as mods/ at its root.
  if (-not (Test-Path -LiteralPath (Join-Path $sourceDir 'mods'))) {
    $dirs = @(Get-ChildItem -LiteralPath $sourceDir -Directory -Force)
    $files = @(Get-ChildItem -LiteralPath $sourceDir -File -Force)
    if ($dirs.Count -eq 1 -and $files.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $dirs[0].FullName 'mods'))) {
      $sourceDir = $dirs[0].FullName
    } else {
      throw "В сборке нет папки mods: $sourceDir"
    }
  }

  $archive = Join-Path $work 'modpack-source.zip'
  & $zipTool -Source $sourceDir -PackVersion $Version -LoaderVersion $LoaderVersion -Output $archive
  if (-not (Test-Path -LiteralPath $archive)) { throw "Не удалось собрать архив" }

  & python $validator --zip $archive --version $Version
  if ($LASTEXITCODE -ne 0) { throw "Архив не прошёл проверку (см. сообщение выше)" }

  $releaseNotes = if ([string]::IsNullOrWhiteSpace($Notes)) { "Сборка $Version." } else { $Notes.Trim() }
  $sourceTag = "source-$Version-" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  Write-Host "Загружаю временный архив-источник в prerelease $sourceTag ..."
  & gh release create $sourceTag $archive --repo $Repo --target main --prerelease `
    --title "Source for modpack $Version (temporary)" `
    --notes "Temporary source archive for the Publish modpack workflow. Safe to delete."
  if ($LASTEXITCODE -ne 0) { $sourceTag = $null; throw "Не удалось загрузить архив-источник" }

  $runsBefore = @(& gh run list --repo $Repo --workflow publish-modpack.yml --event workflow_dispatch --limit 50 --json databaseId | ConvertFrom-Json | ForEach-Object { [string]$_.databaseId })
  $dry = if ($DryRun) { "true" } else { "false" }
  Write-Host "Запускаю GitHub Actions: сборка, проверка и подпись..."
  & gh workflow run publish-modpack.yml --repo $Repo --ref main `
    -f "version=$Version" -f "source_release=$sourceTag" -f "notes=$releaseNotes" -f "dry_run=$dry"
  if ($LASTEXITCODE -ne 0) { throw "Не удалось запустить workflow publish-modpack.yml" }

  $runId = $null
  for ($i = 0; $i -lt 20 -and -not $runId; $i++) {
    Start-Sleep -Seconds 2
    $runs = & gh run list --repo $Repo --workflow publish-modpack.yml --event workflow_dispatch --limit 50 --json databaseId,displayTitle | ConvertFrom-Json
    $run = $runs | Where-Object { $_.displayTitle -eq "Publish modpack $Version" -and ($runsBefore -notcontains [string]$_.databaseId) } | Select-Object -First 1
    if ($run) { $runId = $run.databaseId }
  }
  if (-not $runId) { throw "Workflow запущен, но его номер не найден. Проверь https://github.com/$Repo/actions" }

  $runUrl = "https://github.com/$Repo/actions/runs/$runId"
  Write-Host "Запуск: $runUrl"
  if ($DryRun) {
    Write-Host "Режим DRY RUN: релиз не будет опубликован."
  } else {
    Write-Host "Подпись выполняется в защищённом окружении modpack-release. Владелец репозитория должен подтвердить запуск в GitHub (Actions или письмо)."
  }
  # gh run watch exits on the first transient GitHub API/network error, so poll with retries instead.
  $finalStatus = $null
  $finalConclusion = $null
  for ($i = 0; $i -lt 720; $i++) {
    $runJson = & gh run view $runId --repo $Repo --json status,conclusion 2>$null
    if ($LASTEXITCODE -eq 0 -and $runJson) {
      try {
        $state = $runJson | ConvertFrom-Json
        $finalStatus = [string]$state.status
        $finalConclusion = [string]$state.conclusion
      } catch { }
      if ($finalStatus -eq 'completed') { break }
      if ($i % 6 -eq 0) { Write-Host ("  Статус workflow: " + $finalStatus) }
    }
    Start-Sleep -Seconds 5
  }
  if ($finalStatus -ne 'completed' -or $finalConclusion -ne 'success') {
    throw "Workflow завершился с ошибкой ($finalConclusion): $runUrl . Временный источник $sourceTag оставлен для повторного запуска."
  }
  $published = $true
  if ($DryRun) {
    Write-Host "DRY RUN успешен: архив проверен и подписан, релиз не создавался."
  } else {
    Write-Host "Готово! Опубликован релиз pack-$Version : https://github.com/$Repo/releases/tag/pack-$Version"
    & gh release view "pack-$Version" --repo $Repo --json url,assets --jq '.url + " | " + ([.assets[].name] | join(", "))'
  }
} finally {
  if ($sourceTag -and $published -and -not $KeepSourceRelease) {
    & gh release delete $sourceTag --repo $Repo --yes --cleanup-tag *> $null
    if ($LASTEXITCODE -eq 0) { Write-Host "Временный prerelease $sourceTag удалён." }
    else { Write-Warning "Не удалось удалить временный prerelease $sourceTag — удали его вручную." }
  }
  if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
