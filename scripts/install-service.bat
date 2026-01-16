@echo off
REM Install Process Control Windows Service

echo Installing Process Control Service...
echo.

REM Check if built
if not exist "target\release\ProcessControlService.exe" (
    echo Service executable not found!
    echo Please run build-release.bat first.
    exit /b 1
)

REM Install the service
target\release\ProcessControlService.exe --install

if %ERRORLEVEL% NEQ 0 (
    echo Service installation failed!
    exit /b 1
)

echo.
echo Service installed successfully!
echo.
echo To start the service, run:
echo   sc start ProcessControlService
echo.
echo Or open Services management console and start "Process Control Service"
