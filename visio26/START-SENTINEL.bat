@echo off
title SENTINEL LAB
cd /d "%~dp0"
set "PYTHON_CMD="
where py >nul 2>&1 && set "PYTHON_CMD=py"
if not defined PYTHON_CMD where python >nul 2>&1 && set "PYTHON_CMD=python"
if not defined PYTHON_CMD (
    echo Python was not found. Install Python 3.10 or newer and try again.
    pause
    exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
    %PYTHON_CMD% -m venv .venv
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed.
    pause
    exit /b 1
)
start "SENTINEL LAB servers" ".venv\Scripts\python.exe" "run_all.py"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5001/"
echo SENTINEL LAB is available on localhost ports 5000, 5001, and 5002.
