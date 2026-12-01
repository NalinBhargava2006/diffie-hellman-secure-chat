@echo off
rem ==========================================================================
rem  Two-laptop chat, laptop 1: runs the relay for the network and opens
rem  your own chat window. Your friend then runs join.bat with your address.
rem
rem    host.bat              normal relay
rem    host.bat attack       Mallory relay: replays real signatures
rem    host.bat attack-key   Mallory relay: signs with her own key
rem
rem  Both laptops must be on the same Wi-Fi or phone hotspot.
rem ==========================================================================
setlocal
cd /d "%~dp0"
title DH Secure Chat - host

set "MODE=%~1"
set "PORT=8765"
set "SERVER_ARGS=--verbose"
set "SERVER_TITLE=DH Chat - relay server (network)"
if "%MODE%"=="" goto :mode_ok
if /i "%MODE%"=="attack" (
    set "SERVER_ARGS=--verbose --attacker"
    set "SERVER_TITLE=DH Chat - MALLORY attacker relay (network)"
    goto :mode_ok
)
if /i "%MODE%"=="attack-key" (
    set "SERVER_ARGS=--verbose --attacker-key"
    set "SERVER_TITLE=DH Chat - MALLORY attacker relay, own key (network)"
    goto :mode_ok
)
echo Unknown option "%MODE%".
echo Usage: host.bat [attack ^| attack-key]
goto :fail
:mode_ok

call "%~dp0tools\setup_env.bat"
if errorlevel 1 goto :fail

rem ---- relay, reachable from other machines --------------------------------
netstat -ano | findstr /r /c:"0\.0\.0\.0:%PORT% .*LISTENING" >nul
if not errorlevel 1 (
    echo [server] A network relay is already running on port %PORT%, reusing it.
    goto :show_address
)
netstat -ano | findstr /r /c:":%PORT% .*LISTENING" >nul
if not errorlevel 1 (
    echo [error] Port %PORT% is taken by a local-only relay, probably from start.bat.
    echo         Close that server window and run host.bat again.
    goto :fail
)
echo [server] Starting: %SERVER_TITLE%
echo          If Windows Firewall asks, allow Python on PRIVATE networks.
start "%SERVER_TITLE%" cmd /k ""%VENV_PY%" -m server.relay --host 0.0.0.0 --port %PORT% %SERVER_ARGS%"
set /a TRIES=0
:wait_server
set /a TRIES+=1
netstat -ano | findstr /r /c:"0\.0\.0\.0:%PORT% .*LISTENING" >nul
if not errorlevel 1 goto :show_address
if %TRIES% geq 15 (
    echo [error] The relay did not start on port %PORT%. Check the server window.
    goto :fail
)
ping -n 2 127.0.0.1 >nul
goto :wait_server

rem ---- tell the user what to give their friend -----------------------------
:show_address
set "LANIP="
for /f "delims=" %%i in ('""%VENV_PY%" "%~dp0tools\lan_ip.py""') do set "LANIP=%%i"
echo.
echo ==============================================================
if defined LANIP (
    echo    Your address:  %LANIP%
    echo    On the other laptop run:   join.bat %LANIP%
) else (
    echo    Could not detect your address. Run ipconfig and use the
    echo    "IPv4 Address" of your Wi-Fi adapter with join.bat.
)
echo ==============================================================
echo.

rem ---- your own chat window -----------------------------------------------
set "NAME="
set /p "NAME=Your name in the chat (e.g. alice): "
if not defined NAME set "NAME=alice"
start "" "%VENV_PYW%" -m client.gui --name "%NAME%" --connect --server ws://127.0.0.1:%PORT%
echo.
echo Chat window opened. Keep the server window open while you chat.
echo You can close this window.
pause
exit /b 0

:fail
echo.
pause
exit /b 1
