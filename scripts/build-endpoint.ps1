param([switch]$PackageOnly)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path $PSScriptRoot -Parent)
$stage = 'work\endpoint-build'
$output = 'release\Endpoint-Windows'
$python = "$stage\venv\Scripts\python.exe"
$exe = "$output\CyberBlackBox-Endpoint.exe"
if (!$PackageOnly) {
    if (!(Test-Path $python)) {
        & .venv\Scripts\python.exe -m venv "$stage\venv"
        if ($LASTEXITCODE) { throw 'Cannot create build environment' }
    }
    & $python -m pip install -r deploy/agent/windows-endpoint.lock
    if ($LASTEXITCODE) { throw 'Dependency install failed' }
    & $python -m PyInstaller --noconfirm --onefile --windowed --noupx --name CyberBlackBox-Endpoint --paths . --exclude-module cbb.cli --exclude-module cbb.service --exclude-module cbb.api --exclude-module yara --distpath $output --workpath "$stage\build" --specpath $stage scripts/endpoint_app.py
    if ($LASTEXITCODE) { throw 'Endpoint build failed' }
}
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
Set-Content -LiteralPath "$output\SHA256.txt" -Value $hash -Encoding ascii
Copy-Item -LiteralPath 'deploy\agent\Install-Endpoint.cmd' -Destination $output -Force
Copy-Item -LiteralPath 'docs\WINDOWS_ENDPOINT.md' -Destination "$output\Quick-start.txt" -Force
$zip = 'release\CyberBlackBox-Endpoint-Windows.zip'
Compress-Archive -LiteralPath @($exe,"$output\Install-Endpoint.cmd","$output\Quick-start.txt","$output\SHA256.txt") -DestinationPath $zip -Force
Get-FileHash -LiteralPath $zip -Algorithm SHA256 | Format-List
