@echo off
chcp 65001 >nul
setlocal
set "DEV_ROOT=%~dp0..\.."
set "PY=%DEV_ROOT%\.venv\Scripts\python.exe"
set "SCRIPT=%~dp0inspect_cloud.py"

if "%~1"=="" (
    "%PY%" "%SCRIPT%" interactive
) else (
    "%PY%" "%SCRIPT%" %*
)
endlocal
