@echo off
rem ==========================================================================
rem  Diffie-Hellman Secure Chat - one-click launcher (Windows)
rem
rem    start.bat              relay server + Alice and Bob chat windows
rem    start.bat attack       Mallory relay: replays real signatures
rem    start.bat attack-key   Mallory relay: signs with her own key
rem
rem  First run creates .venv and installs requirements automatically.
rem  Tip: tick "Insecure mode" in both windows before connecting to watch
rem  the attack succeed instead of being blocked.
rem ==========================================================================
setlocal
cd /d "%~dp0"
title DH Secure Chat - launcher

set "MODE=%~1"
set "PORT=8765"
set "VENV_PY=%~dp0.venv\Scripts\python.exe"
set "VENV_PYW=%~dp0.venv\Scripts\pythonw.exe"

set "SERVER_ARGS=--verbose"
set "SERVER_TITLE=DH Chat - relay server"
if "%MODE%"=="" goto :mode_ok
if /i "%MODE%"=="attack" (
    set "SERVER_ARGS=--verbose --attacker"
    set "SERVER_TITLE=DH Chat - MALLORY attacker relay"
    goto :mode_ok
)
if /i "%MODE%"=="attack-key" (
    set "SERVER_ARGS=--verbose --attacker-key"
    set "SERVER_TITLE=DH Chat - MALLORY attacker relay, own key"
    goto :mode_ok
)
echo Unknown option "%MODE%".
echo Usage: start.bat [attack ^| attack-key]
goto :fail
:mode_ok

echo ==============================================
echo    Diffie-Hellman Secure Chat
echo ==============================================

rem ---- 1. virtual environment ------------------------------------------------
if exist "%VENV_PY%" goto :check_deps
echo [setup] First run: creating virtual environment in .venv ...
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY goto :no_python
%PY% -m venv .venv
if errorlevel 1 goto :fail

rem ---- 2. dependencies -------------------------------------------------------
:check_deps
"%VENV_PY%" -c "import websockets, cryptography" >nul 2>nul
if not errorlevel 1 goto :deps_ok
echo [setup] Installing dependencies ...
"%VENV_PY%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 goto :fail
:deps_ok

rem ---- 3. relay server -------------------------------------------------------
netstat -ano | findstr /r /c:":%PORT% .*LISTENING" >nul
if errorlevel 1 goto :start_server
echo [server] Something is already listening on port %PORT%, reusing it.
echo          Close that server window first if you wanted a different mode.
goto :start_clients

:start_server
echo [server] Starting: %SERVER_TITLE%
start "%SERVER_TITLE%" cmd /k ""%VENV_PY%" -m server.relay --port %PORT% %SERVER_ARGS%"
set /a TRIES=0
:wait_server
set /a TRIES+=1
netstat -ano | findstr /r /c:":%PORT% .*LISTENING" >nul
if not errorlevel 1 goto :start_clients
if %TRIES% geq 15 goto :server_failed
ping -n 2 127.0.0.1 >nul
goto :wait_server

rem ---- 4. chat windows -------------------------------------------------------
:start_clients
echo [client] Opening Alice's window ...
start "" "%VENV_PYW%" -m client.gui --name alice --connect --server ws://127.0.0.1:%PORT% --geometry 1100x680+30+30
ping -n 2 127.0.0.1 >nul
echo [client] Opening Bob's window ...
start "" "%VENV_PYW%" -m client.gui --name bob --connect --server ws://127.0.0.1:%PORT% --geometry 1100x680+420+330
echo.
echo Done. Close the chat windows and the server window when you are finished.
ping -n 6 127.0.0.1 >nul
exit /b 0

rem ---- errors ----------------------------------------------------------------
:no_python
echo [error] Python was not found. Install Python 3.11+ from https://www.python.org
echo         and tick "Add python.exe to PATH" during setup.
goto :fail

:server_failed
echo [error] The relay server did not start on port %PORT%. Check the server window.
goto :fail

:fail
echo.
pause
exit /b 1
