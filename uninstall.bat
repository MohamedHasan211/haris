@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY if exist "%ProgramFiles%\Python312\python.exe" set "PY=%ProgramFiles%\Python312\python.exe"
if not defined PY for /f "delims=" %%I in ('where python 2^>nul') do if not defined PY set "PY=%%I"
if not defined PY schtasks /Delete /TN "Haris\Watch" /F
if not defined PY schtasks /Delete /TN "Haris\Tray" /F
if not defined PY echo   Python not found. Removed the two scheduled tasks directly.
if not defined PY pause
if not defined PY exit /b 1
"%PY%" haris.py uninstall
echo.
echo   Press any key to close this window.
pause >nul
