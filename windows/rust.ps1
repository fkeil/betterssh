# Puts a Rust into C:/bssh-rust (or into BSSH_RUST) that only helper.ps1 uses, for bssh-ksm.exe. It changes no other Rust and no PATH.
# To get rid of it, delete the directory.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
# The sum is the one of rustup-init.exe.sha256 beside the file, as in ksm/rust.sh.
$version = '1.100.1'; $rustup = '1.29.4'; $sum = '0dc87b5146cae6cc2f7dd73ba0c44d5937cdbb50b3937d6a5bb3b9a8f303876b'
$own = if ($env:BSSH_RUST) { $env:BSSH_RUST } else { 'C:/bssh-rust' }
New-Item -ItemType Directory -Force $own | Out-Null
Invoke-WebRequest "https://static.rust-lang.org/rustup/archive/$rustup/x86_64-pc-windows-msvc/rustup-init.exe" -OutFile "$own/rustup-init.exe"
if ((Get-FileHash "$own/rustup-init.exe" -Algorithm SHA256).Hash -ne $sum) { Remove-Item "$own/rustup-init.exe"; throw 'rustup-init.exe is not the file that windows/rust.ps1 knows, so it is not started' }
$env:RUSTUP_HOME = "$own/rustup"; $env:CARGO_HOME = "$own/cargo"; $env:RUSTUP_INIT_SKIP_PATH_CHECK = 'yes'
# It writes what it does to stderr, which is no error.
$ErrorActionPreference = 'Continue'
& "$own/rustup-init.exe" -y --no-modify-path --profile minimal --default-toolchain $version --target aarch64-pc-windows-msvc 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 3
if ($LASTEXITCODE -ne 0) { throw 'Rust was not installed' }
Remove-Item "$own/rustup-init.exe"
"ok: Rust $version is in $own"
