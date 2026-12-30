# Builds static OpenSSL libraries for Windows x64 and Arm on an x64 Windows computer, into C:/ossl.
# Needs Git and Visual Studio's C++ build tools with the ARM64 libraries. Takes a good while.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$t = Get-Date
if (-not (Test-Path C:/vcpkg)) { git clone -q --depth 1 https://github.com/microsoft/vcpkg C:/vcpkg }
if (-not (Test-Path C:/vcpkg/vcpkg.exe)) { & C:/vcpkg/bootstrap-vcpkg.bat -disableMetrics | Select-Object -Last 2 }
$env:VCPKG_DISABLE_METRICS = '1'
# Release libraries only: the debug half would double the time.
foreach ($a in 'x64','arm64') {
  $f = "C:/vcpkg/triplets/$a-windows-static-md.cmake"
  if (-not (Test-Path $f)) { $f = "C:/vcpkg/triplets/community/$a-windows-static-md.cmake" }
  New-Item -ItemType Directory -Force C:/trip | Out-Null
  $txt = Get-Content $f -Raw
  Set-Content "C:/trip/bssh-$a.cmake" ($txt + "`nset(VCPKG_BUILD_TYPE release)`n")
}
# One after the other: at the same time they unpack the same tool over each other and fail.
foreach ($a in 'x64','arm64') {
  & C:/vcpkg/vcpkg.exe install "openssl:bssh-$a" --overlay-triplets=C:/trip "--x-install-root=C:/ossl/$a" "--x-buildtrees-root=C:/bt/$a" "--x-packages-root=C:/pk/$a" --host-triplet=bssh-x64 *> "C:/ossl-$a.log"
}
foreach ($a in 'x64','arm64') { "== $a"; Get-Content C:/ossl-$a.log -Tail 5; Get-ChildItem C:/ossl/$a -Recurse -Filter libcrypto.lib | ForEach-Object { "$($_.FullName) $($_.Length)" } }
"minutes: $([math]::Round(((Get-Date)-$t).TotalMinutes,1))"
