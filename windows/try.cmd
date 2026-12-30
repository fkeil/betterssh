@echo off
rem Runs the two test programs next to this file and shows what they say. Nothing is installed or changed.
cd /d "%~dp0"
echo Computer: %PROCESSOR_ARCHITECTURE% %PROCESSOR_ARCHITEW6432%
smoke.exe
echo smoke: exit code %ERRORLEVEL%
relay.exe
echo relay: exit code %ERRORLEVEL%
echo Both exit codes must be 0.
if not "%1"=="nopause" pause
