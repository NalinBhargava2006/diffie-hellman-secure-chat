@echo off
rem ==========================================================================
rem  Two-laptop chat, laptop 2: connects to the relay started by host.bat.
rem
rem    join.bat 192.168.1.23      use the address host.bat printed
rem    join.bat                   asks for the address
rem ==========================================================================
setlocal
cd /d "%~dp0"
title DH Secure Chat - join

set "PORT=8765"
set "HOST=%~1"
if not defined HOST set /p "HOST=Address shown by host.bat on the other laptop: "
if not defined HOST (
    echo [error] No address given.
    goto :fail
)

call "%~dp0tools\setup_env.bat"
if errorlevel 1 goto :fail

echo [check] Trying to reach %HOST%:%PORT% ...
"%VENV_PY%" -c "import socket,sys;socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=4).close()" "%HOST%" %PORT% 2>nul
if errorlevel 1 (
    echo [error] Cannot reach %HOST% on port %PORT%. Check that:
    echo           - host.bat is running on the other laptop and its server window is open
    echo           - both laptops are on the same Wi-Fi or phone hotspot
    echo             ^(college and public Wi-Fi often block laptop-to-laptop traffic^)
    echo           - the other laptop allowed Python through Windows Firewall
    goto :fail
)
echo [check] OK.

set "NAME="
set /p "NAME=Your name in the chat (e.g. bob): "
if not defined NAME set "NAME=bob"
start "" "%VENV_PYW%" -m client.gui --name "%NAME%" --connect --server ws://%HOST%:%PORT%
echo.
echo Chat window opened. Compare the safety code with the other laptop:
echo if they match, nobody is in the middle. You can close this window.
pause
exit /b 0

:fail
echo.
pause
exit /b 1
