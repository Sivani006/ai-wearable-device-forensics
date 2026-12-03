@echo off
title Install WearForensics AI
set "APP_DIR=%LOCALAPPDATA%\Programs\WearForensicsAI"
echo Installing WearForensics AI to "%APP_DIR%"...
mkdir "%APP_DIR%" 2>nul
mkdir "%APP_DIR%\sample_datasets" 2>nul
copy /Y "%~dp0WearForensicsAI.exe" "%APP_DIR%\WearForensicsAI.exe" >nul
copy /Y "%~dp0sample_datasets\*" "%APP_DIR%\sample_datasets\" >nul

powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\WearForensics AI.lnk'); $s.TargetPath = '%APP_DIR%\WearForensicsAI.exe'; $s.WorkingDirectory = '%APP_DIR%'; $s.Description = 'AI-Powered Wearable Device Forensics and Anomaly Detection System'; $s.Save()"

echo.
echo Installed successfully!
echo A Desktop shortcut "WearForensics AI" has been created.
echo Launching WearForensics AI...
start "" "%APP_DIR%\WearForensicsAI.exe"
