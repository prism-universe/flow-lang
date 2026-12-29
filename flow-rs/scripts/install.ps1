# Flow single-binary installer for Windows (PowerShell)
# Supports local build install OR remote GitHub Release download with SHA-256 verification.
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\flow\bin",
    [string]$BinaryPath = (Join-Path $PSScriptRoot "..\target\release\flow.exe"),
    [string]$Repo = $env:FLOW_REPO,      # e.g. "yourname/flow"
    [string]$Version = $env:FLOW_VERSION # e.g. "v0.5.0" (defaults to latest)
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$dest = Join-Path $InstallDir "flow.exe"

if (Test-Path $BinaryPath) {
    Copy-Item -Path $BinaryPath -Destination $dest -Force
    Write-Host "Installed local flow.exe to $dest"
} elseif ($Repo) {
    $tag = if ($Version) { $Version } else { (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest").tag_name }
    $asset = "flow-$tag-x86_64-pc-windows-msvc.zip"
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
        Copy-Item -Path (Join-Path $tmp "flow.exe") -Destination $dest -Force
        Write-Host "Verified SHA-256 and installed flow $tag to $dest"
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
} else {
    throw "No local flow.exe found at $BinaryPath and no -Repo specified. Build with 'cargo build --release' or pass -Repo 'owner/repo'."
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
    Write-Host "Added $InstallDir to User PATH. Restart your terminal to run 'flow'."
} else {
    Write-Host "$InstallDir is already on User PATH."
}
