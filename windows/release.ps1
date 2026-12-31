# Builds what is given to others: out/bssh-windows-arm64.zip and out/bssh-windows-x86_64.zip, on an x64 Windows computer after openssl.ps1.
# With a Rust (rust.ps1) they have bssh-ksm.exe in them, for vaults of Keeper. release.sh beside this file does it in the VM. With arm64 or x86_64 it makes only that one. The programs run on every 64-bit processor that Windows 11 runs on.
param([string[]]$only = @('arm64', 'x86_64'))
$ErrorActionPreference = 'Stop'
$env:BLOOD_CPU = 'generic'   # Otherwise x64 needs AVX2, and Arm needs ARMv8.1.
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$inc0 = $env:INCLUDE; $lib0 = $env:LIB
Set-Location (Split-Path $PSScriptRoot); New-Item -ItemType Directory -Force out | Out-Null
# The kind of processor in the header. A program of ours that is mixed (ARM64EC, ARM64X) has something in its load configuration.
# Microsoft's own DLL for Arm is ARM64X: for Arm programs it is an ordinary ARM64 one, and it has a second half for ARM64EC.
function Machine($file) {
  $all = & "$tools\dumpbin.exe" /nologo /headers /loadconfig $file | Out-String
  if ($file -like '*.exe' -and $all -match '(?m)^\s*0*[1-9A-F][0-9A-F]* (Hybrid|CHPE) metadata pointer') { return 'mixed' }
  if ($all -match '(?m)^\s*([0-9A-F]+) machine') { $Matches[1] }
}
foreach ($a in @(@{ to = 'arm64'; vs = 'arm64'; machine = 'AA64' }, @{ to = 'x86_64'; vs = 'x64'; machine = '8664' })) {
  if ($a.to -notin $only) { continue }
  $env:INCLUDE = $inc0; $env:LIB = $lib0
  foreach ($l in (cmd /c "`"$vs\Common7\Tools\VsDevCmd.bat`" -no_logo -host_arch=x64 -arch=$($a.vs) && set")) {
    if ($l -match '^(INCLUDE|LIB|LIBPATH)=(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] }
    if ($l -match '^VCToolsInstallDir=(.*)$') { $tools = "$($Matches[1])bin\Hostx64\x64" }
    if ($l -match '^VCToolsRedistDir=(.*)$') { $redist = $Matches[1] }
  }
  $ssl = "C:/ossl/$($a.vs)/bssh-$($a.vs)"
  $env:INCLUDE = "$ssl/include;$env:INCLUDE"; $env:LIB = "$ssl/lib;$env:LIB"
  $to = "out/bssh-windows-$($a.to)"
  if (Test-Path $to) { Remove-Item -Recurse $to }
  New-Item -ItemType Directory "$to/check" | Out-Null
  $dll = (Get-Item "$redist\$($a.vs)\Microsoft.VC*.CRT\vcruntime140.dll").FullName
  foreach ($d in $to, "$to/check") { Copy-Item $dll $d }
  Copy-Item windows/README.txt, windows/install.cmd, windows/check/check.cmd, LICENSE, NOTICE, THIRD-PARTY.txt $to
  # From release.sh: which commit this is.
  if (Test-Path windows/version.txt) { Copy-Item windows/version.txt "$to/check" }
  # A target other than this computer's has to be named.
  $target = @(if ($a.vs -eq 'arm64') { '--target', 'windows-arm64' })
  foreach ($p in @('bssh.main', 'bssh.exe'), @('bssh.check.main', 'check/bssh-check.exe'), @('smoke.main', 'check/crypto.exe')) {
    & blood build $p[0] --release @target -o "$to/$($p[1])"
    if ($LASTEXITCODE -ne 0) { throw "$($p[0]) for $($a.to) does not build" }
  }
  & "$PSScriptRoot/helper.ps1" $a.vs "$to/bssh-ksm.exe"
  if ($LASTEXITCODE -eq 0) { Copy-Item ksm/LICENCES.txt "$to/bssh-ksm-licences.txt" } elseif ($LASTEXITCODE -ne 3) { throw "bssh-ksm for $($a.to) does not build" }
  foreach ($f in Get-ChildItem -Recurse $to -Include *.exe, *.dll) {
    $m = Machine $f.FullName
    "$($a.to) $($f.Name): $m"
    if ($m -ne $a.machine) { throw "$($f.Name) is for $m, not for $($a.machine)" }
  }
  Compress-Archive -Force $to "$to.zip"
  "ok: $to.zip"
}
