@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%api-time-capsule\scripts\tape.py" %*
exit /b %ERRORLEVEL%
