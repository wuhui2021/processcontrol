@echo off
REM Build script for Process Control

echo Building Process Control...
echo.

REM Build workspace
cargo build --workspace

if %ERRORLEVEL% NEQ 0 (
    echo Build failed!
    exit /b 1
)

echo.
echo Build completed successfully!
echo.
echo Binaries:
echo   - target\debug\ProcessControlService.exe
echo   - target\debug\ProcessControlGUI.exe
