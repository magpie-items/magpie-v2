# Verified installer for Magpie v2 on Windows x86_64.
# Always verifies SHA-256 against SHA256SUMS.txt before extracting or installing.
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "magpie-items/magpie-v2"
$AssetSuffix = "windows-x86_64"
$InstallDir = if ($env:MAGPIE_INSTALL_DIR) { $env:MAGPIE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "MagpieV2\bin" }
$Version = if ($env:MAGPIE_VERSION) { $env:MAGPIE_VERSION } else { "latest" }
$Headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "magpie-v2-installer" }

if ($Version -eq "latest") {
    $Tag = $null
    try {
        $Latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
        $Tag = $Latest.tag_name
    }
    catch {
        $Tag = $null
    }
    if (-not $Tag) {
        $Releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=1" -Headers $Headers
        if ($Releases -and $Releases.Count -gt 0) {
            $Tag = $Releases[0].tag_name
        }
    }
    if (-not $Tag) {
        throw "Could not resolve latest release tag for $Repo."
    }
} else {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
}

if ($Tag -notmatch '^v[A-Za-z0-9._-]+$' -or $Tag.Contains('..')) {
    throw "Invalid release tag '$Tag'."
}

$ArchiveBasename = "magpie-v2-$Tag-$AssetSuffix"
$Archive = "$ArchiveBasename.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("magpie-v2-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive and SHA256SUMS.txt ($Tag)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedSha = $null
    foreach ($Line in Get-Content -Path $SumsPath) {
        if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Archive) {
                $ExpectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedSha) {
        throw "Checksum entry for $Archive missing from SHA256SUMS.txt."
    }

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 mismatch for $Archive (expected $ExpectedSha, got $ActualSha)."
    }
    Write-Host "SHA-256 verified ($ActualSha)."

    $UnpackDir = Join-Path $TmpDir "unpack"
    Expand-Archive -Path $ArchivePath -DestinationPath $UnpackDir -Force
    $BinSrc = Join-Path (Join-Path $UnpackDir $ArchiveBasename) "magpie-v2.exe"
    if (-not (Test-Path -Path $BinSrc -PathType Leaf)) {
        throw "Expected $ArchiveBasename\magpie-v2.exe inside release archive."
    }
    $BinItem = Get-Item -Path $BinSrc
    if (($BinItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing symlink/reparse point binary inside release archive."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $BinDst = Join-Path $InstallDir "magpie-v2.exe"
    Copy-Item -Path $BinSrc -Destination $BinDst -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Parts = if ($UserPath) { $UserPath.Split(";") } else { @() }
    if ($Parts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your user PATH (reopen your terminal to use 'magpie-v2')."
    }

    Write-Host ""
    Write-Host "Installed magpie-v2 to $BinDst"
    & $BinDst --version
    Write-Host ""
    Write-Host "Next step - launch browser GUI setup:"
    Write-Host "  `"$BinDst`" --setup"
}
finally {
    if (Test-Path -Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
