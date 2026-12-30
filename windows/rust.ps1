# Puts a Rust into C:/bssh-rust (or into BSSH_RUST) that only helper.ps1 uses, for bssh-ksm.exe. It changes no other Rust and no PATH.
# To get rid of it, delete the directory.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$version = '1.100.1'; $rustup = '1.29.4'
$own = if ($env:BSSH_RUST) { $env:BSSH_RUST } else { 'C:/bssh-rust' }
New-Item -ItemType Directory -Force $own | Out-Null
$at = "https://static.rust-lang.org/rustup/archive/$rustup/x86_64-pc-windows-msvc/rustup-init.exe"
Invoke-WebRequest $at -OutFile "$own/rustup-init.exe"
$got = (Invoke-WebRequest "$at.sha256").Content
if ($got -is [byte[]]) { $got = [Text.Encoding]::ASCII.GetString($got) }
if ((Get-FileHash "$own/rustup-init.exe").Hash -ne $got.Split(' ')[0].Trim()) { throw 'rustup-init.exe is not what its checksum says' }
$env:RUSTUP_HOME = "$own/rustup"; $env:CARGO_HOME = "$own/cargo"; $env:RUSTUP_INIT_SKIP_PATH_CHECK = 'yes'
# It writes what it does to stderr, which is no error.
$ErrorActionPreference = 'Continue'
& "$own/rustup-init.exe" -y --no-modify-path --profile minimal --default-toolchain $version --target aarch64-pc-windows-msvc 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 3
if ($LASTEXITCODE -ne 0) { throw 'Rust was not installed' }
Remove-Item "$own/rustup-init.exe"
"ok: Rust $version is in $own"
