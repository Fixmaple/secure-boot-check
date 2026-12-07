@echo off
rem Free Secure Boot certificate check by Fixmaple - https://fixmaple.com
rem Asks for Administrator rights, runs the read-only check, saves the report next to this file and opens it.
net session >nul 2>&1
if errorlevel 1 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-SecureBootCerts.ps1" -Explain -Open -OutputPath "%~dp0."
echo.
pause
