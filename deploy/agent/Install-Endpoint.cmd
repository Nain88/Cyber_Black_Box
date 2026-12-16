@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; function Get-EndpointDigest($file){$sha=[Security.Cryptography.SHA256]::Create(); try {[BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($file))).Replace('-','')} finally {$sha.Dispose()}}; $name='CyberBlackBox-Endpoint.exe'; $hash=(Get-Content -LiteralPath 'SHA256.txt' -Raw).Trim(); if((Get-EndpointDigest $name) -ne $hash){throw 'Checksum mismatch'}; $folder=Join-Path $env:LOCALAPPDATA 'CyberBlackBox\Endpoint'; New-Item -Path $folder -ItemType Directory -Force | Out-Null; $target=Join-Path $folder $name; Copy-Item -LiteralPath $name -Destination $target -Force; if((Get-EndpointDigest $target) -ne $hash){throw 'Copy verification failed'}; $link=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('Programs')) 'Cyber Black Box Endpoint.lnk')); $link.TargetPath=$target; $link.WorkingDirectory=$folder; $link.Save()"
if errorlevel 1 (
 echo Installation failed. Check the package and close any running copy.
 pause
 exit /b 1
)
echo Installed. Open Cyber Black Box Endpoint from the Start menu.
pause
