# One part of the Windows checks, on an x64 Windows computer after openssl.ps1. Parts can run at the same time:
#   smoke, relay      build and run the program that uses every package, and the ConPTY relay
#   spike             tests of the feasibility code
#   arm               build smoke and relay for Windows on Arm (they need an Arm computer to run)
#   crypto, keys, ... tests of that package
param([Parameter(Mandatory)][string]$what)
$ErrorActionPreference = 'Continue'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$inc0 = $env:INCLUDE; $lib0 = $env:LIB
function Use-Arch($a) {
  $env:INCLUDE = $inc0; $env:LIB = $lib0
  $out = cmd /c "`"$vs\Common7\Tools\VsDevCmd.bat`" -no_logo -host_arch=x64 -arch=$(if ($a -eq 'x64') {'x64'} else {'arm64'}) && set"
  foreach ($l in $out) { if ($l -match '^(INCLUDE|LIB|LIBPATH)=(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] } }
  $r = "C:/ossl/$a/bssh-$a"
  $env:INCLUDE = "$r/include;$env:INCLUDE"; $env:LIB = "$r/lib;$env:LIB"
}
function Step($n, [scriptblock]$b) {
  $t = Get-Date; $o = & $b 2>&1 | Out-String; $c = $LASTEXITCODE
  "{0} {1} ({2:n1}s)" -f $(if ($c -eq 0) {'ok  '} else {'FAIL'}), $n, ((Get-Date)-$t).TotalSeconds
  ($o.Trim() -split "`n" | Select-Object -Last $(if ($c -eq 0) {2} else {14})) | ForEach-Object { "     $_" }
}
$root = Split-Path $PSScriptRoot; Set-Location $root; New-Item -ItemType Directory -Force out, spike/out | Out-Null
if ($what -eq 'arm') {
  Use-Arch arm64
  Step 'smoke build arm64' { blood build smoke.main --target windows-arm64 -o out/smoke-arm64.exe }
  Set-Location $root/spike
  Step 'relay build arm64' { blood build bssh.relay.main --target windows-arm64 -o out/relay-arm64.exe }
  return
}
Use-Arch x64
switch ($what) {
  'smoke' { Step 'smoke build x64' { blood build smoke.main -o out/smoke.exe }; if (Test-Path out/smoke.exe) { Step 'smoke run x64' { ./out/smoke.exe } } }
  'relay' { Set-Location $root/spike; Step 'relay build x64' { blood build bssh.relay.main -o out/relay.exe }; if (Test-Path out/relay.exe) { Step 'relay run x64' { ./out/relay.exe } } }
  'spike' { Set-Location $root/spike; Step 'spike tests' { blood test --skip-tag must_trap wire evp bssh } }
  default { Step "tests $what" { blood test $what } }
}
