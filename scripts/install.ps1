# Verified installer for Magpie v2 on Windows x86_64.
# Always verifies SHA-256 against SHA256SUMS.txt, extracts only the expected binary entry
# without full-archive Zip Slip exposure, and verifies --version before replacing the binary.
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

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

if ($Tag -notmatch '^v[A-Za-z0-9._-]+\z' -or $Tag.Contains('..')) {
    throw "Invalid release tag '$Tag'."
}

$ArchiveBasename = "magpie-v2-$Tag-$AssetSuffix"
$Archive = "$ArchiveBasename.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("magpie-v2-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

$StagedDst = $null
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

    # Extract ONLY the exact expected binary member via ZipFile (never Expand-Archive over arbitrary entries).
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ExpectedEntryA = "$ArchiveBasename/magpie-v2.exe"
    $ExpectedEntryB = "$ArchiveBasename\magpie-v2.exe"
    $BinSrc = Join-Path $TmpDir "magpie-v2.exe"
    $Zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        $Entry = $Zip.Entries | Where-Object { $_.FullName -eq $ExpectedEntryA -or $_.FullName -eq $ExpectedEntryB } | Select-Object -First 1
        if (-not $Entry) {
            throw "Expected $ExpectedEntryA inside release archive."
        }
        $InStream = $Entry.Open()
        $OutStream = [System.IO.File]::Open($BinSrc, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $InStream.CopyTo($OutStream)
        }
        finally {
            $OutStream.Dispose()
            $InStream.Dispose()
        }
    }
    finally {
        $Zip.Dispose()
    }

    if (Test-Path -Path $InstallDir) {
        $DirItem = Get-Item -Path $InstallDir
        if (($DirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or -not $DirItem.PSIsContainer) {
            throw "Refusing symlink/reparse point or non-directory at $InstallDir."
        }
    } else {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }

    $BinDst = Join-Path $InstallDir "magpie-v2.exe"
    if (Test-Path -Path $BinDst) {
        $DstItem = Get-Item -Path $BinDst
        if (($DstItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $DstItem.PSIsContainer) {
            throw "Refusing to overwrite symlink/reparse point or directory at $BinDst."
        }
    }

    $StagedDst = Join-Path $InstallDir ("magpie-v2.tmp-" + [System.Guid]::NewGuid().ToString("N") + ".exe")
    Copy-Item -Path $BinSrc -Destination $StagedDst -Force
    $VerOut = & $StagedDst --version
    if ($LASTEXITCODE -ne 0) {
        throw "Staged binary failed --version check (exit $LASTEXITCODE)."
    }
    $ExpectedVer = $Tag.Substring(1)
    if ("$VerOut" -notlike "*$ExpectedVer*") {
        throw "Staged binary version '$VerOut' does not match expected '$ExpectedVer'."
    }
    Move-Item -Path $StagedDst -Destination $BinDst -Force
    $StagedDst = $null

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Parts = if ($UserPath) { $UserPath.Split(";") } else { @() }
    if ($Parts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your user PATH (reopen your terminal to use 'magpie-v2')."
    }

    Write-Host ""
    Write-Host "Installed magpie-v2 to $BinDst"
    Write-Host "$VerOut"
    Write-Host ""
    Write-Host "Next step - launch browser GUI setup:"
    Write-Host "  & `"$BinDst`" --setup"
}
finally {
    if ($StagedDst -and (Test-Path -Path $StagedDst)) {
        Remove-Item -Path $StagedDst -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
