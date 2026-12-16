param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\pktwatch\bin",
    [string]$Repo = "OrewaLuffy56/pktwatch"
)

$ErrorActionPreference = "Stop"

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
switch ($arch) {
    "X64" { $target = "x86_64-pc-windows-msvc" }
    default {
        throw "Unsupported Windows architecture '$arch'. Prebuilt Windows binaries target x86_64 (X64)."
    }
}

$archive = "pktwatch-$target.zip"
if ($Version -eq "latest") {
    $baseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
}

$tmpDir = Join-Path $env:TEMP ("pktwatch-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archive
    $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $archive from $baseUrl..."
    Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match ("\s+\*?" + [Regex]::Escape($archive) + "$") } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "Checksum entry for '$archive' not found in SHA256SUMS.txt"
    }
    $expectedSha = ($expectedLine -split '\s+')[0].ToLowerInvariant()
    $actualSha = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
    if ($expectedSha -ne $actualSha) {
        throw "SHA256 mismatch for $archive! Expected $expectedSha, got $actualSha"
    }
    Write-Host "SHA256 verified ($actualSha)."

    $unpackDir = Join-Path $tmpDir "unpack"
    Expand-Archive -Path $archivePath -DestinationPath $unpackDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $destExe = Join-Path $InstallDir "pktwatch.exe"
    Copy-Item (Join-Path $unpackDir "pktwatch.exe") -Destination $destExe -Force

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $pathParts = if ($userPath) { $userPath -split ';' } else { @() }
    if (-not ($pathParts -contains $InstallDir)) {
        $newPath = (@($pathParts | Where-Object { $_ }) + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH (open a new terminal if needed)."
    }

    Write-Host ""
    Write-Host "Installed pktwatch to $destExe"
    Write-Host "Next steps on Windows:"
    Write-Host "  - Offline PCAP replay (pktwatch dump.pcap) and 'pktwatch doctor' work immediately."
    Write-Host "  - For live capture, install Npcap (https://npcap.com/) with WinPcap API-compatible mode checked."
    Write-Host "  - Verify environment readiness anytime with: pktwatch doctor"
}
finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir
    }
}
