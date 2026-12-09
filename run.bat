@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if not defined PY if exist "%ProgramFiles%\Python312\python.exe" set "PY=%ProgramFiles%\Python312\python.exe"
if not defined PY if exist "%ProgramFiles%\Python311\python.exe" set "PY=%ProgramFiles%\Python311\python.exe"
if not defined PY for /f "delims=" %%I in ('where python 2^>nul') do if not defined PY set "PY=%%I"
if not defined PY echo   MISMATCH no Python found. Install it from python.org, tick "Add python to PATH", then run this file again.
if not defined PY pause
if not defined PY exit /b 1
if not exist "haris.py" echo   MISMATCH haris.py is missing next to run.bat.
if not exist "haris.py" pause
if not exist "haris.py" exit /b 1
echo   Python: %PY%
"%PY%" haris.py install
echo.
echo   Install finished. Press any key to close this window.
pause >nul
