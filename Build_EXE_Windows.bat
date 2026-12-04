@echo off
setlocal
title Subdomain Finder Pro - Windows EXE Builder
cd /d "%~dp0"

echo ==========================================
echo   Subdomain Finder Pro - EXE Builder
echo ==========================================
echo.

where py >nul 2>nul
if errorlevel 1 (
  echo Python build tools are missing.
  echo Install Python 3.11 or newer from https://www.python.org/downloads/windows/
  echo During installation, enable "Add Python to PATH".
  pause
  exit /b 1
)

echo Installing build dependencies...
py -m pip install --upgrade pip
if errorlevel 1 goto :error
py -m pip install -r requirements.txt
if errorlevel 1 goto :error

echo.
echo Building standalone Windows application...
py -m PyInstaller --noconfirm --clean --onefile --windowed --name SubdomainFinderPro subdomain_finder_windows.py
if errorlevel 1 goto :error

echo.
echo SUCCESS!
echo Your EXE is here:
echo %~dp0dist\SubdomainFinderPro.exe
echo.
pause
exit /b 0

:error
echo.
echo BUILD FAILED. Check the error messages above.
pause
exit /b 1
