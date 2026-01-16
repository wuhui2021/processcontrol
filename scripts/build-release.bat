@echo off
REM Release build script for Process Control

echo Building Process Control (Release)...
echo.

REM Build workspace in release mode
cargo build --workspace --release

if %ERRORLEVEL% NEQ 0 (
    echo Build failed!
    exit /b 1
)

echo.
echo Build completed successfully!
echo.
echo Binaries:
echo   - target\release\ProcessControlService.exe
echo   - target\release\ProcessControlGUI.exe
echo.
