@echo off
rem Installs bssh for this user, without administrator rights: see README.txt. The same as "bssh.exe install" in a terminal.
if not exist "%~dp0bssh.exe" (
  echo bssh.exe is not beside install.cmd.
  echo If you see this folder inside of a zip file, unpack all of it first: right-click the zip, "Extract All...".
  echo Then start install.cmd in the new folder.
  echo.
  pause
  exit /b 1
)
"%~dp0bssh.exe" install
echo.
pause
