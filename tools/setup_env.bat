@echo off
rem Shared by host.bat and join.bat: make sure .venv exists and has the
rem dependencies. Sets VENV_PY / VENV_PYW. Exits with errorlevel 1 on failure.
set "VENV_PY=%~dp0..\.venv\Scripts\python.exe"
set "VENV_PYW=%~dp0..\.venv\Scripts\pythonw.exe"

if exist "%VENV_PY%" goto :deps
echo [setup] First run: creating virtual environment in .venv ...
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
    echo [error] Python was not found. Install Python 3.11+ from https://www.python.org
    echo         and tick "Add python.exe to PATH" during setup.
    exit /b 1
)
%PY% -m venv "%~dp0..\.venv"
if errorlevel 1 exit /b 1

:deps
"%VENV_PY%" -c "import websockets, cryptography" >nul 2>nul
if not errorlevel 1 exit /b 0
echo [setup] Installing dependencies ...
"%VENV_PY%" -m pip install --disable-pip-version-check -q -r "%~dp0..\requirements.txt"
if errorlevel 1 exit /b 1
exit /b 0
