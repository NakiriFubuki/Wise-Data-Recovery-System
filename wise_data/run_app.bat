@echo off
REM Legacy name — always forwards to the single launcher.
cd /d "%~dp0.."
if not exist "%~dp0..\START_HERE.bat" (
  echo [ERROR] START_HERE.bat not found next to the wise_data folder.
  pause
  exit /b 1
)
call "%~dp0..\START_HERE.bat"
exit /b %ERRORLEVEL%
