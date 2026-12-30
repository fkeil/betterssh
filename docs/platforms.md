# Better SSH: build targets

| Platform | Blood target | Client | Server | State |
| --- | --- | --- | --- | --- |
| Linux x64 | `linux-x64` | v1 | v1 | Feasibility test runs |
| Windows x64 | `windows-x64` | v1 | v1 | All tests pass in the VM, except the four below |
| Windows on Arm | `windows-arm64` | **v1, required** | not requested | Test programs build; not run on an Arm computer yet |
| macOS on Apple silicon | `macos-arm64` | v1 | v1 | Not started, tested later |

## Windows x64

Checked on 2026-12-30 in the Windows VM, with a static OpenSSL 3.5.10:

- The program that uses every package runs: key exchange, key files and host files.
- The feasibility relay runs: one thread owns the Windows console (ConPTY) and wakes the socket loop.
- Tests: `crypto` 17, `spike` 19, `keys` 9 and `hostfiles` 8 passed. Four are skipped:
  - three in `keys`, which are written for Linux and macOS. The permission check of a key file does not exist
    for Windows yet, so **bssh refuses every key file there**. It is needed before the client works.
  - one in `hostfiles`, because it starts `ssh-keygen`. Microsoft's version 10.4 hangs when started with a hidden
    console, even for `ssh-keygen -?`. Microsoft's `ssh` and our program do not.

To repeat it: `windows/openssl.ps1` once, then the parts of `windows/test.ps1`.

## Windows on Arm

The client must be a native Arm program, not the x64 one under Windows' emulation.

- **Blood** marks this target "experimental, cross-compile only (ABI checks only)". Its documentation reports
  one Arm laptop on which version 0.0.22 passed the ABI checks and built Blood, but it is not part of their
  automatic tests, and 0.0.26 has no ready-made compiler for Windows on Arm. We build on another machine and
  must do the running tests ourselves.
- **Checked on 2026-12-30:** on the x64 Windows VM, the program that uses every package and the ConPTY relay
  build and link as native ARM64 programs, C shims and a static OpenSSL 3.5.10 included (`windows/test.ps1 arm`).
  The `tui` library compiles for Arm as well; nothing that uses it was linked yet.
- **First run:** copy `smoke.exe`, `relay.exe`, `vcruntime140.dll` (ARM64) and `windows/try.cmd` into one folder on
  the Arm computer and start `try.cmd`.
- **`vcruntime140.dll`**: every Windows build of ours needs it, x64 too, and a fresh Windows may lack it. The
  release ships it next to the program.
- **Our code:** no x86-only instructions in Blood or in the C shims without a portable path, and no reliance on
  x86's strong memory order.
- **Every test run** also generates code for `windows-arm64`, so that a break shows at once.
- **Release condition:** the client's tests pass on a real Windows on Arm computer. The x64 test VM is
  meant to build the program; it cannot run it.
