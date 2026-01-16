@echo off
REM Uninstall Process Control Windows Service

echo Uninstalling Process Control Service...
echo.

REM Stop the service if running
echo Stopping service...
sc stop ProcessControlService >nul 2>&1

REM Wait for service to stop
timeout /t 2 /nobreak >nul

REM Uninstall the service
target\release\ProcessControlService.exe --uninstall

if %ERRORLEVEL% NEQ 0 (
    echo Service uninstallation failed!
    exit /b 1
)

echo.
echo Service uninstalled successfully!
