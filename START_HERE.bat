@echo off
REM ============================================================
REM  Wise Data Recovery — ONLY launcher
REM  Always closes the old window and starts the latest app.py
REM ============================================================
cd /d "%~dp0"
title Wise Data Recovery

setlocal EnableExtensions EnableDelayedExpansion
set "APPDIR=%~dp0wise_data"
set "APPPY=%APPDIR%\app.py"
set "KILLPY=%APPDIR%\kill_old_app.py"
set "PY_EXE="
set "EXITCODE="

if not exist "%APPPY%" (
  echo [ERROR] Missing: %APPPY%
  pause
  exit /b 1
)

call :pick_python
if not defined PY_EXE (
  echo [ERROR] No Python found. Install Python 3 from https://www.python.org/downloads/
  echo Enable "Add python.exe to PATH" during setup, then try again.
  pause
  exit /b 1
)

echo ========================================
echo  Wise Data Recovery
echo ========================================
echo  Closing old window ^(if any^), then starting latest build...
echo.

"%PY_EXE%" -B "%KILLPY%" 2>nul
timeout /t 1 /nobreak >nul

if exist "%APPDIR%\__pycache__" rd /s /q "%APPDIR%\__pycache__" 2>nul
if exist "%~dp0__pycache__" rd /s /q "%~dp0__pycache__" 2>nul
del /f /q "%APPDIR%\core_engine.pyc" 2>nul
del /f /q "%APPDIR%\app.pyc" 2>nul

echo  App:    %APPPY%
echo  Python: %PY_EXE%
echo.

"%PY_EXE%" -B "%APPPY%"
set "EXITCODE=%ERRORLEVEL%"

if not "%EXITCODE%"=="0" (
  echo.
  echo [ERROR] App exited with code %EXITCODE%
  echo If PySide6 is missing, run:
  echo   "%PY_EXE%" -m pip install PySide6
  echo.
  pause
)
exit /b %EXITCODE%

:pick_python
if exist "%APPDIR%\.venv\Scripts\python.exe" (
  set "PY_EXE=%APPDIR%\.venv\Scripts\python.exe"
  goto :eof
)
if exist "%~dp0.venv\Scripts\python.exe" (
  set "PY_EXE=%~dp0.venv\Scripts\python.exe"
  goto :eof
)
for /d %%D in ("%LocalAppData%\Programs\Python\Python*") do (
  if exist "%%~fD\python.exe" (
    set "PY_EXE=%%~fD\python.exe"
    goto :eof
  )
)
for /d %%D in ("%ProgramFiles%\Python*") do (
  if exist "%%~fD\python.exe" (
    set "PY_EXE=%%~fD\python.exe"
    goto :eof
  )
)
for /d %%D in ("%ProgramFiles(x86)%\Python*") do (
  if exist "%%~fD\python.exe" (
    set "PY_EXE=%%~fD\python.exe"
    goto :eof
  )
)
for /d %%D in ("%LocalAppData%\Python\pythoncore-*") do (
  if exist "%%~fD\python.exe" (
    set "PY_EXE=%%~fD\python.exe"
    goto :eof
  )
)
for /f "delims=" %%P in ('where python 2^>nul') do (
  echo %%P | find /I "WindowsApps" >nul
  if errorlevel 1 (
    set "PY_EXE=%%P"
    goto :eof
  )
)
where py >nul 2>nul
if not errorlevel 1 (
  for /f "delims=" %%V in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do (
    echo %%V | find /I "WindowsApps" >nul
    if errorlevel 1 set "PY_EXE=%%V"
  )
)
goto :eof
