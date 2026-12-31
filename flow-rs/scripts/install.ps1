# Flow single-binary installer for Windows (PowerShell)
# Supports both local build install and remote GitHub Release download (with SHA-256 verification).
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\flow\bin",
    [string]$BinaryPath = "",
    [string]$Repo = $(if ($env:FLOW_REPO) { $env:FLOW_REPO } else { "prism-universe/flow-lang" }),
    [string]$Version = $env:FLOW_VERSION,
    [string]$Variant = $(if ($env:FLOW_VARIANT) { $env:FLOW_VARIANT } else { "slim" }),
    [switch]$Full
)

$ErrorActionPreference = "Stop"
if ($Full) { $Variant = "full" }
$prefix = if ($Variant -eq "full") { "flow-full" } else { "flow" }
if (-not $BinaryPath -and $PSScriptRoot) {
    $BinaryPath = Join-Path $PSScriptRoot "..\target\release\flow.exe"
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$dest = Join-Path $InstallDir "flow.exe"

if ($BinaryPath -and (Test-Path $BinaryPath)) {
    Copy-Item -Path $BinaryPath -Destination $dest -Force
    Write-Host "Installed local flow.exe to $dest"
} elseif ($Repo) {
    $tag = if ($Version) { $Version } else { (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest").tag_name }
    $asset = "$prefix-$tag-x86_64-pc-windows-msvc.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
    $tmp = Join-Path $env:TEMP ("flow_dl_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $zipPath = Join-Path $tmp $asset
        $sumsPath = Join-Path $tmp "SHA256SUMS.txt"
        Write-Host "Downloading $baseUrl/$asset ..."
        Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile $zipPath
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath

        $expected = (Get-Content $sumsPath | Where-Object { $_ -match [regex]::Escape($asset) } | ForEach-Object { ($_ -split "\s+")[0].ToLower() })
        if (-not $expected) { throw "Checksum entry for $asset not found in SHA256SUMS.txt" }
        $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { throw "SHA-256 mismatch! expected=$expected actual=$actual" }

        Expand-Archive -Path $zipPath -DestinationPath $tmp -Force
        $old = "$dest.old"
        if (Test-Path $old) { Remove-Item -Path $old -Force -ErrorAction SilentlyContinue }
        if (Test-Path $dest) { Move-Item -Path $dest -Destination $old -Force }
        Copy-Item -Path (Join-Path $tmp "flow.exe") -Destination $dest -Force
        Write-Host "Verified SHA-256 and installed $prefix $tag to $dest"
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
} else {
    throw "No local flow.exe found and no -Repo specified."
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to User PATH (and current session)."
} else {
    if ($env:Path -notlike "*$InstallDir*") {
        $env:Path = "$env:Path;$InstallDir"
    }
    Write-Host "$InstallDir is already on User PATH."
}
