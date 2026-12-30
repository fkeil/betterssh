@echo off
rem Checks whether bssh works on this computer. It needs no server and no administrator rights, takes less than a minute, types by itself
rem into this window, and changes nothing. The result is on the screen and in bssh-check.txt, without names, addresses or keys.
setlocal
cd /d "%~dp0"
echo Please do not type while this runs.
"check\bssh-check.exe" "%~dp0bssh.exe" bssh-check.txt
set result=%ERRORLEVEL%
if %result% gtr 1 echo FAIL the check ended with %result%>>bssh-check.txt
"check\crypto.exe" 2>check\crypto.txt
if errorlevel 1 set result=1
echo cryptography and protocols, exit status %ERRORLEVEL%:>>bssh-check.txt
findstr /v Hardened check\crypto.txt >>bssh-check.txt
findstr /v Hardened check\crypto.txt
del check\crypto.txt
echo.
if %result%==0 (echo Everything works.) else (echo Something does not work.)
echo The file bssh-check.txt is what to send back.
if not "%1"=="nopause" pause
exit /b %result%
