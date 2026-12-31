# Builds bssh-ksm.exe, the program that asks Keeper for bssh (docs/vaults.md section 2), as ksm/build.sh does it on Linux: helper.ps1 x64|arm64 FILE
# It needs a Rust in C:/bssh-rust (rust.ps1) or in PATH, LLVM's clang-cl for Arm, and the environment of Visual Studio's compiler for that
# processor. Without Rust this ends with 3: bssh works without the program, except for vaults of Keeper.
param([string]$a, [string]$to)
$own = if ($env:BSSH_RUST) { $env:BSSH_RUST } else { 'C:/bssh-rust' }
$cargo = Get-Item "$own/rustup/toolchains/*/bin/cargo.exe" -ErrorAction SilentlyContinue | Select-Object -Last 1
if ($cargo) { $env:PATH = "$($cargo.DirectoryName);$env:PATH" }
elseif (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
  'bssh-ksm.exe is not built, because there is no Rust here. bssh works without it, except for vaults of Keeper. For a Rust of its own: windows/rust.ps1'
  exit 3
}
$here = (Split-Path $PSScriptRoot).Replace('\', '/')
$env:CARGO_HOME = "$own/cargo"; $env:CARGO_TARGET_DIR = "$own/target"; $env:RUSTUP_AUTO_INSTALL = '0'
$for = if ($a -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
# It needs no DLL that does not come with Windows, and takes those only from there and not from the directory where it lies (0x800). Of this computer only the names of C files are in it, which begin with the directory of this Rust.
$flags = @('-Ctarget-feature=+crt-static', '-Clink-arg=/DEPENDENTLOADFLAG:0x800') + (@($own, "$here/ksm") | ForEach-Object { "--remap-path-prefix=$_=/x"; "--remap-path-prefix=$($_.Replace('/', '\'))=/x" })
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
# openssl.ps1 has one. Without it the crate takes objects that its authors have assembled.
$nasm = Get-Item C:/vcpkg/downloads/tools/nasm/*/nasm.exe -ErrorAction SilentlyContinue | Select-Object -Last 1
if ($nasm) { $env:PATH = "$($nasm.DirectoryName);$env:PATH" } else { $env:AWS_LC_SYS_PREBUILT_NASM = '1' }
& cargo build --release --locked --target $for --manifest-path "$here/ksm/Cargo.toml" 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 15
if ($LASTEXITCODE -ne 0) { exit 1 }
Copy-Item "$own/target/$for/release/bssh-ksm.exe" $to
exit 0
