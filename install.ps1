[CmdletBinding()]
param(
    [string]$Version = $(if ($env:MIMIFY_VERSION) { $env:MIMIFY_VERSION } else { "latest" }),
    [string]$Repo = $(if ($env:MIMIFY_REPO) { $env:MIMIFY_REPO } else { "ehristoforu/1357900" }),
    [string]$InstallDir = $(if ($env:MIMIFY_INSTALL_DIR) { $env:MIMIFY_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\mimify\bin" }),
    [switch]$FromSource,
    [switch]$Uninstall,
    [switch]$NoMenu
)

$ErrorActionPreference = "Stop"
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
$ProgressPreference = "SilentlyContinue"

function Add-ToUserPath([string]$dir) {
    $trimmed = $dir.TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($userPath) {
        $entries = @($userPath -split ';' | Where-Object { $_ })
    }
    if (-not ($entries | Where-Object { $_.Trim().TrimEnd('\') -ieq $trimmed })) {
        $entries += $dir
        [Environment]::SetEnvironmentVariable("Path", ($entries -join ';'), "User")
        Write-Host "PATH обновлён: $dir" -ForegroundColor Green
    }
    $current = @($env:Path -split ';' | Where-Object { $_ })
    if (-not ($current | Where-Object { $_.Trim().TrimEnd('\') -ieq $trimmed })) {
        $env:Path = "$dir;$env:Path"
    }
    return
}

function Remove-FromUserPath([string]$dir) {
    $trimmed = $dir.TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath) {
        $filtered = @($userPath -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\') -ine $trimmed) })
        [Environment]::SetEnvironmentVariable("Path", ($filtered -join ';'), "User")
    }
    if ($env:Path) {
        $current = @($env:Path -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\') -ine $trimmed) })
        $env:Path = ($current -join ';')
    }
    return
}

function Invoke-MimifyInstall {
    if ($Uninstall) {
        $exePath = Join-Path $InstallDir "mimify.exe"
        if (Test-Path -LiteralPath $exePath) {
            Remove-Item -LiteralPath $exePath -Force
            Write-Host "✔ Удалён: $exePath" -ForegroundColor Green
        } else {
            Write-Host "Бинарник не найден: $exePath" -ForegroundColor Yellow
        }
        $licensePath = Join-Path $InstallDir "LICENSE.mimify"
        if (Test-Path -LiteralPath $licensePath) {
            Remove-Item -LiteralPath $licensePath -Force
        }
        Remove-FromUserPath $InstallDir
        if ((Test-Path -LiteralPath $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) {
            Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
        }
        $configDir = Join-Path $env:APPDATA "mimify"
        Write-Host "Конфигурация сохранена: $configDir"
        return
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("mimify-install-" + [Guid]::NewGuid().ToString("N"))
    $extract = Join-Path $tmp "extract"
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $binary = $null
        $licenseSrc = $null
        if ($FromSource) {
            $git = Get-Command git -ErrorAction SilentlyContinue
            $cargo = Get-Command cargo -ErrorAction SilentlyContinue
            if (-not $git) { throw "Для -FromSource нужен git" }
            if (-not $cargo) { throw "Для -FromSource нужен cargo" }
            $sourceDir = $env:MIMIFY_SOURCE_DIR
            $cwd = (Get-Location).Path
            if (-not $sourceDir -and (Test-Path (Join-Path $cwd "Cargo.toml")) -and (Test-Path (Join-Path $cwd "clients\desktop"))) {
                $sourceDir = $cwd
            }
            if (-not $sourceDir) {
                $sourceDir = Join-Path $tmp "src"
                $url = "https://github.com/$Repo.git"
                if ($Version -eq "latest") {
                    & git clone --depth 1 $url $sourceDir
                } else {
                    & git clone --depth 1 --branch $Version $url $sourceDir
                }
                if ($LASTEXITCODE -ne 0) { throw "Не удалось клонировать $url" }
            }
            Write-Host "Сборка mimify из исходников..." -ForegroundColor Cyan
            Push-Location $sourceDir
            try {
                & cargo build --release -p mimify-cli
                if ($LASTEXITCODE -ne 0) { throw "cargo build завершился с ошибкой" }
            } finally {
                Pop-Location
            }
            $binary = Join-Path $sourceDir "target\release\mimify.exe"
            if (-not (Test-Path -LiteralPath $binary)) {
                throw "Бинарник не найден после сборки: $binary"
            }
            $licenseSrc = Join-Path $sourceDir "LICENSE"
        } else {
            $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x86_64" }
            $asset = "mimify-windows-$arch.zip"
            if ($Version -eq "latest") {
                $base = "https://github.com/$Repo/releases/latest/download"
            } else {
                $base = "https://github.com/$Repo/releases/download/$Version"
            }
            $zip = Join-Path $tmp $asset
            Write-Host "Загрузка $asset..." -ForegroundColor Cyan
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zip
            } catch {
                throw "Не удалось скачать $asset (проверьте MIMIFY_REPO=$Repo и версию $Version)"
            }
            try {
                $sums = [string](Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS").Content
                $expected = $null
                foreach ($line in ($sums -split "`r?`n")) {
                    $parts = @($line.Trim() -split '\s+')
                    if ($parts.Length -ge 2) {
                        $name = $parts[1] -replace '^\./', ''
                        if ($name -eq $asset) { $expected = $parts[0] }
                    }
                }
                if ($expected) {
                    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actual -ne $expected.ToLowerInvariant()) {
                        throw "SHA256 не совпадает для $asset"
                    }
                }
            } catch {
                if ($_.Exception.Message -like "SHA256*") { throw }
            }
            New-Item -ItemType Directory -Force -Path $extract | Out-Null
            Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
            $found = Get-ChildItem -Path $extract -Recurse -Filter "mimify.exe" -File | Select-Object -First 1
            if (-not $found) { throw "mimify.exe не найден в архиве" }
            $binary = $found.FullName
            $licenseSrc = Join-Path $extract "LICENSE"
        }

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $target = Join-Path $InstallDir "mimify.exe"
        Copy-Item -LiteralPath $binary -Destination $target -Force
        if ($licenseSrc -and (Test-Path -LiteralPath $licenseSrc)) {
            Copy-Item -LiteralPath $licenseSrc -Destination (Join-Path $InstallDir "LICENSE.mimify") -Force
        }
        if (-not $FromSource) {
            foreach ($name in @("WinDivert.dll", "WinDivert64.sys")) {
                $file = Get-ChildItem -Path $extract -Recurse -Filter $name -File -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($file) {
                    Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $InstallDir $name) -Force
                }
            }
        }
        Get-ChildItem -LiteralPath $InstallDir -File | Where-Object { $_.Name -eq "mimify.exe" -or $_.Name -like "WinDivert*" } | ForEach-Object {
            Unblock-File -LiteralPath $_.FullName -ErrorAction SilentlyContinue
        }
        Add-ToUserPath $InstallDir

        Write-Host ""
        Write-Host "✔ mimify установлен: $target" -ForegroundColor Green
        Write-Host "  Запуск меню: mimify"
        Write-Host "  Команды: mimify test · mimify tune · mimify service status · mimify run"
        Write-Host "  Конфиг: $(Join-Path $env:APPDATA 'mimify')"
        if (-not (Test-Path (Join-Path $InstallDir "WinDivert.dll"))) {
            Write-Host "  ! WinDivert.dll не найден рядом с mimify.exe — нужен для packet-режима" -ForegroundColor Yellow
            Write-Host "    Скачайте WinDivert (официальный релиз) и положите WinDivert.dll и WinDivert64.sys в $InstallDir"
        }

        if (-not $NoMenu -and $env:MIMIFY_NO_MENU -ne "1" -and [Environment]::UserInteractive) {
            & $target
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Invoke-MimifyInstall
