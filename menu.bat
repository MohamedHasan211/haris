@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if not defined PY for /f "delims=" %%I in ('where python 2^>nul') do if not defined PY set "PY=%%I"
if not defined PY echo   MISMATCH no Python found. Run run.bat first.
if not defined PY pause
if not defined PY exit /b 1
:menu
cls
echo.
echo    HARIS
echo   ------------------------------------
echo   1  Status            (halah)
echo   2  Space on C:       (masaha)
echo   3  Report            (taqreer)
echo   4  Update itself
echo   5  Ask in Arabic
echo   0  Exit
echo.
set "c="
set /p "c=Choose: "
if "%c%"=="1" "%PY%" haris.py status
if "%c%"=="2" "%PY%" haris.py space
if "%c%"=="3" "%PY%" haris.py ask "التقرير"
if "%c%"=="4" "%PY%" haris.py update
if "%c%"=="5" "%PY%" haris.py ask --interactive
if "%c%"=="0" exit /b 0
echo.
pause
goto menu
