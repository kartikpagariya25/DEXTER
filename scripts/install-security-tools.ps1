# Installs the tools Dexter's `dexter tools` reported as missing:
# trufflehog, checkov, nikto, katana, zap, jwt_tool.
# Safe to re-run. Each tool is independent - one failing does not block the rest.

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$toolsBin = Join-Path $repoRoot "tools\bin"
New-Item -ItemType Directory -Force -Path $toolsBin | Out-Null

function Test-Tool($name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

function Install-GithubWindowsBinary($repo, $exeName) {
    Write-Host "`n=== $exeName ==="
    if (Test-Tool $exeName) { Write-Host "already installed."; return }
    try {
        $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
        $asset = $release.assets | Where-Object { $_.name -match "windows.*amd64" } | Select-Object -First 1
        if (-not $asset) {
            Write-Warning "no Windows release asset found for $repo - get it manually: https://github.com/$repo/releases"
            return
        }
        $downloadPath = Join-Path $env:TEMP $asset.name
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $downloadPath
        if (-not (Test-Path $downloadPath)) {
            Write-Warning "$($asset.name) vanished right after download - your antivirus (McAfee) likely quarantined it. See the note at the end of this script."
            return
        }
        if ($asset.name -match '\.zip$') {
            Expand-Archive -Path $downloadPath -DestinationPath $toolsBin -Force
        } elseif ($asset.name -match '\.tar\.gz$|\.tgz$') {
            tar -xzf $downloadPath -C $toolsBin
        }
        Remove-Item $downloadPath -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $toolsBin "$exeName.exe")) {
            Write-Host "$exeName installed to $toolsBin"
        } else {
            Write-Warning "$exeName.exe not found in $toolsBin after extracting - antivirus may have removed it. See the note at the end."
        }
    } catch {
        Write-Warning "$exeName install failed: $($_.Exception.Message)"
    }
}

Install-GithubWindowsBinary "projectdiscovery/katana" "katana"
Install-GithubWindowsBinary "trufflesecurity/trufflehog" "trufflehog"

Write-Host "`n=== checkov ==="
if (Test-Tool "checkov") {
    Write-Host "already installed."
} else {
    try {
        pip install checkov
    } catch {
        Write-Warning "checkov install failed: $($_.Exception.Message)"
    }
}

Write-Host "`n=== jwt_tool ==="
if (Test-Tool "jwt_tool") {
    Write-Host "already installed."
} else {
    try {
        $jwtDir = Join-Path $repoRoot "tools\jwt_tool"
        if (-not (Test-Path (Join-Path $jwtDir "jwt_tool.py"))) {
            git clone --depth 1 https://github.com/ticarpi/jwt_tool $jwtDir
        }
        $shim = Join-Path $toolsBin "jwt_tool.cmd"
        "@echo off`r`npython `"$jwtDir\jwt_tool.py`" %*" | Set-Content -Path $shim -Encoding ASCII
        Write-Host "jwt_tool shim created at $shim"
    } catch {
        Write-Warning "jwt_tool install failed: $($_.Exception.Message)"
    }
}

Write-Host "`n=== nikto ==="
if (Test-Tool "nikto") {
    Write-Host "already installed."
} else {
    try {
        if (-not (Test-Tool "perl")) {
            Write-Host "perl not found - installing Strawberry Perl (needed to run nikto.pl)..."
            if (Test-Tool "winget") {
                winget install -e --id StrawberryPerl.StrawberryPerl --accept-package-agreements --accept-source-agreements
            } else {
                Write-Warning "winget not found. Install Perl manually: https://strawberryperl.com/"
            }
        }
        $niktoDir = Join-Path $repoRoot "tools\nikto"
        if (-not (Test-Path (Join-Path $niktoDir "program\nikto.pl"))) {
            git clone --depth 1 https://github.com/sullo/nikto $niktoDir
        }
        $shim = Join-Path $toolsBin "nikto.cmd"
        "@echo off`r`nperl `"$niktoDir\program\nikto.pl`" %*" | Set-Content -Path $shim -Encoding ASCII
        Write-Host "nikto shim created at $shim"
    } catch {
        Write-Warning "nikto install failed: $($_.Exception.Message)"
    }
}

Write-Host "`n=== zap ==="
if (Test-Tool "winget") {
    winget install -e --id ZAP.ZAP --accept-package-agreements --accept-source-agreements
    Write-Host "ZAP installed. You still need to start its daemon yourself before scanning: zap.sh -daemon (or the Docker image) - see README."
} else {
    Write-Warning "winget not found. Install ZAP manually: https://www.zaproxy.org/download/"
}

$currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($currentPath -notlike "*$toolsBin*") {
    [Environment]::SetEnvironmentVariable("Path", "$currentPath;$toolsBin", "User")
    Write-Host "`nAdded $toolsBin to your user PATH."
}

Write-Host "`nDone. Close and reopen PowerShell, then run: dexter tools"
Write-Host @"

If katana (or anything else) still shows as 'missing' after this, McAfee almost
certainly deleted or quarantined the .exe on sight - this is normal for
port-scanning/crawling/fuzzing tools and is a false positive, not a real threat.
Fix: open McAfee > Real-Time Scanning / PC Security Settings > Excluded Files,
and add this folder as an exclusion:
    $toolsBin
Then re-run this script so the file can be downloaded and kept.
"@
