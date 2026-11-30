@echo off
rem Switch the console to UTF-8, otherwise the text in this file is garbled on a GBK terminal.
chcp 65001 >nul 2>&1
rem Obsidra supervisor launch script (Windows)
rem
rem Usage:
rem   start.bat                  run in the foreground (Ctrl-C to stop)
rem   start.bat -addr :9000      extra args are passed through to obsidra as-is
rem
rem It does one thing: run obsidra.exe, then use the exit code to decide whether to relaunch.
rem
rem   0      user stopped normally      -> leave the loop
rem   other  crash                    -> rerun after backoff (1->2->4... capped at 60s)
rem
rem This is a private build: upgrading means rebuilding and restarting, so the
rem script does no downloading or binary swapping.

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=obsidra.exe"
if not exist "%BIN%" (
	echo [obsidra] executable not found: %BIN% 1>&2
	exit /b 1
)

set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [obsidra] exited normally
	exit /b 0
)

echo [obsidra] abnormal exit ^(code=!code!^), restarting in !delay!s 1>&2
rem timeout fails in a redirected console, so fall back to ping (N seconds of delay needs N+1 pings).
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
