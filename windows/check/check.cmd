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
rem The program for vaults of Keeper says its version and ends with 2. It asks nobody anything.
set keeper=     bssh-ksm.exe is not in this folder: everything works but Keeper
if not exist "bssh-ksm.exe" goto keeper
"bssh-ksm.exe" version >nul 2>nul
set keeper=%ERRORLEVEL%
if %keeper%==2 (set keeper=ok   the program for Keeper starts) else (set keeper=FAIL the program for Keeper does not start, %keeper%& set result=1)
:keeper
echo %keeper%>>bssh-check.txt
echo %keeper%
rem Which package this is.
if exist "check\version.txt" type "check\version.txt" & type "check\version.txt" >>bssh-check.txt
echo.
if %result%==0 (echo Everything works.) else (echo Something does not work.)
echo The file bssh-check.txt is what to send back.
if not "%1"=="nopause" pause
exit /b %result%
