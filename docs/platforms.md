# Better SSH: build targets

| Platform | Blood target | Client | Server | State |
| --- | --- | --- | --- | --- |
| Linux x64 | `linux-x64` | v1 | v1 | Feasibility test runs |
| Windows x64 | `windows-x64` | v1 | v1 | The client works, tested in the VM. No server yet |
| Windows on Arm | `windows-arm64` | **v1, required** | not requested | The same client builds as an Arm program. `check.cmd` passes on a real laptop, with the list of hosts (2026-12-30, main 15aa34e), and logins from there work, with a password and with a key |
| macOS on Apple silicon | `macos-arm64` | v1 | v1 | Not started, tested later |

## The client on Windows

One source for both processors. What it does differently from `ssh` there is in cli.md section 9.

**Parts.** All calls to the system are in `client/os`: `sockets.c` for both kinds of system, `os.c` for Linux and macOS,
`windows.c` for Windows. The check of who may use a file is in `keys/c/files.c`.

- Threads own what cannot be waited for together with sockets: the console, standard input and output, and the agent's pipe. They
  wake the loop through a socket.
- The settings of the console are put back at every end, and so is what a remote program had switched on in the terminal and
  could not switch off any more: mouse reports, bracketed paste, the alternate screen, a hidden cursor (`client/plan/traces.blood`,
  on Linux too).
- **Secrets in memory.** The pages with keys are locked (`VirtualLock`; the working set is raised first, because the usual one is too
  small). Windows Error Reporting is told to leave the heap out of a crash report. That does not stop an administrator who
  sets up full dumps of programs (`LocalDumps`) or of the whole computer, and hibernation writes all memory to the disk. Only disk
  encryption helps against the last.

**For others.** `windows/release.sh` builds `out/bssh-windows-arm64.zip` and `out/bssh-windows-x86_64.zip` in the VM. It needs
`BLOOD_CPU=generic`: otherwise the x64 program needs AVX2, and the Arm one needs ARMv8.1, which the oldest computers
with Windows 11 for Arm may lack. The script stops if a program in the zip is for another processor, or a mixed one (ARM64EC). Microsoft's
`vcruntime140.dll` for Arm is ARM64X: native ARM64 for our programs, with a second half for ARM64EC that is not used.

**Installed** (install.md). `client/os/install.c` has the calls for it. What was tried in the VM (Windows 11, NTFS):

- `bin` is a junction, which nobody needs rights for. `FSCTL_SET_REPARSE_POINT` on one that is there gives it another target in one step, also while a program runs that was started through it.
- Such a program is asked for its own path with `QueryFullProcessImageName`, which has no junction in it. `GetModuleFileName` says the path that was started, and that leads to the new version after an update. `bssh-ksm.exe` is looked for beside
  the first, so it is always the one of the same version.
- A program that runs cannot be deleted, not even with the rules of POSIX. Its directory can get another name. `bssh uninstall` gives it one, and a `cmd` that starts at the end deletes it afterwards.
- The lock of an update is an open file in bssh's own directory, and does not keep `versions` in there from getting another name. So `bssh uninstall` holds it to the end; only the file itself has to be closed before it can be deleted.
- `Path` in `HKCU\Environment` is read and written with its own type and without filling in variables. .NET's `SetEnvironmentVariable` and `setx` fill them in or cut the text.

**Tests**

| What | How |
| --- | --- |
| Unit tests | `windows/test.ps1` in the VM |
| Install, update and uninstall | `client/windows/update.py PROGRAM`, with `bssh.tried.main` built in the VM |
| The program in a real console (ConPTY) in the VM, against sshd and our server on this Linux computer | `client/windows/run.py own.py`, and the same tests as on Linux with `against_openssh.py`, `native.py`, `attach.py`, `register.py`, `vault.py` or `saved.py` |
| bssh on Linux puts a key on the OpenSSH server of Windows | `client/windows/enrol.py`, with an sshd of its own for each case in the VM |
| A computer we do not have | `check.cmd` in the zip. It needs no server and writes `bssh-check.txt` to send back |

`run.py` starts a small helper in the VM (`far.cs`), which runs `bssh.exe` in a console and passes bytes and keys. Some cases of
`against_openssh.py` need Linux at the client's side, and fail there: comparisons with `stty`, redirections of a Linux
shell, the exact text of a screen that the console paints again, `LD_PRELOAD`, `/dev/full`. `native.py` runs whole; what it leaves out
there says why: links, a pipe and modes of Unix for the list of native hosts, the name server that does not answer, and a paste of 11 MB. "forward to a slow reader" fails there because the helper
stops passing bytes on when `bssh.exe` ends; with a reader inside the VM all 12 MB arrive.

A large paste is slow there, and not because of bssh: the console of the VM gives a program about 7 KB per second, also one that only counts
the keys. `attach.py` and `native.py` skip one case each on Windows for that reason, and `native.py` pastes 30 KB in place of 3 MB while the
connection is away or is cut.

`far.cs` also searches the memory of `bssh.exe` for secrets, as `memtest/look.c` does on Linux: passwords, codes, keys and passphrases of a
login, the second factor, and what goes to a vault. That found one thing, 2026-12-31: what a question shows while somebody types it (a code)
stayed in the buffer for the screen. bssh.exe wipes that now.

Microsoft's `ssh-keygen` and `ssh-add` 10.4 hang without a visible console, even for `ssh-keygen -?`. Microsoft's `ssh` and
our program do not. The test that starts `ssh-keygen` is skipped on Windows for this reason.

On macOS, check first whether `poll` works on `/dev/tty`: older versions did not support it.

## What the vaults need

Which library does the encryption of the connection, and why, is in vaults.md section 0.5.

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| TLS (`client/os/tls.c`) | `libssl.so.3`, in the same package as `libcrypto.so.3` in most distributions. Loaded only when a vault is asked | `libssl.lib`, inside the program | Homebrew's openssl@3. Not tried |
| Which certificates count | The list of the distribution | What Windows trusts | The list of OpenSSL. Not tried |
| Keychain (`client/os/keychain.c`) | `libsecret-1.so.0` if it is there, over D-Bus. It is no dependency of a package | Credential Manager | None yet |
| Locked memory (`crypto/c/vault.c`) | `mlock`, `MADV_DONTDUMP` | `VirtualLock` | `mlock` |
| Keeper (`bssh-ksm`, `ksm/`) | `ksm/build.sh`, 5.2 MB, glibc 2.34 | `windows/helper.ps1`, x64 5.0 MB, Arm 4.5 MB, needs no other DLL | The same source. Not tried |
| How bssh starts it (`client/os/`) | A socket pair, a session of its own, ends with bssh | Two pipes, a job object, no window | Like Linux, but it does not end with bssh by itself. Not tried |

**Rust** is needed for `bssh-ksm` only, 1.88 or newer. `ksm/rust.sh` puts one into `.rust/` of the repository, `windows/rust.ps1` into the directory in `BSSH_RUST`, and neither touches a Rust that is there already.
Without Rust, `release.sh` and `windows/release.ps1` make packages without Keeper and say so. The first build takes long on Windows, five to seven minutes for each processor in the VM, because of the C part of
the library for TLS. `windows/release.sh` puts a Rust into `C:/bssh-rust` of the VM the first time.
A configuration is a pasted line of 900 letters. The console gave bssh one record for each question, which took about two seconds for such a line, so bssh now takes all records up to the Enter key at once: 0.1 to 0.2 seconds.
**Checked** on Windows x64 in the VM, 2026-12-31: `keeper.py`, `vault.py`, `saved.py` and `cockpit.py`. **Not checked:** the program for Arm was only built and has never been started; a configuration in the
Credential Manager, which a login over the network does not have (below); nothing of this on macOS.

**Tests.** `client/vault.py`, `client/saved.py` and `client/keeper.py` start servers of their own on 127.0.0.1 (`client/vault_servers.py`), and for the keychain a `gnome-keyring` on a D-Bus of its own. It never touches the
keychain of whoever runs it: with `BSSH_TEST_HOME` bssh uses none, unless `BSSH_TEST_KEYCHAIN` names it. On Windows it runs through `run.py` like the others.
The case with the Credential Manager is skipped there, because a login over the network has none (error 1312). To try it by hand, at the screen of a Windows computer: `bssh vault add`, answer yes to the question about the
keychain, then `bssh vault test` must ask for nothing.

## Windows on Arm

The client must be a native Arm program, not the x64 one under Windows' emulation.

- **Blood** marks this target "experimental, cross-compile only (ABI checks only)". Its documentation reports
  one Arm laptop on which version 0.0.22 passed the ABI checks and built Blood, but it is not part of their
  automatic tests, and 0.0.26 has no ready-made compiler for Windows on Arm. We build on another machine and
  must do the running tests ourselves.
- **First run, 2026-12-30**, on a real laptop, with `windows/try.cmd`: both test programs ended with 0. So these work on a
  real Arm computer: Blood's code, the C shims, the static OpenSSL 3.5.10 (records, hashes, key exchange, keys and host files), the
  ConPTY, and a thread that owns it and wakes the socket loop.
- **The client, 2026-12-30**, on the same laptop (Windows build 28000): every line of `check.cmd` is ok, built from `72df2e3`. That includes the
  locked memory, the clock that counts sleep, the check of key files, the console, and `bssh.exe` itself against a server in the check. No agent
  ran there. **Next:** a login to a real server.
- **The list of hosts** (`bssh` without arguments, cli.md section 13) runs on Windows x64, in a pseudo console of the VM, 2026-12-30:
  `client/windows/run.py cockpit.py` runs the cases of Linux there with `bssh.exe`, and two of its own. Checked there: the keys as
  Windows Terminal sends them, the mouse, the wheel, a paste, new sizes, the colours for 24 bits, 256, 16 and none, square corners outside
  Windows Terminal; a session in the same window and back, also when bssh was started as `.\bssh`; the questions of the client, with yes, no
  and Ctrl-C; the settings of the console after the list, after a session and after a client that was killed; both programs gone after
  the window was closed; hosts.toml and the list's own files in `%APPDATA%` and `%LOCALAPPDATA%`, with nobody but the user, the system
  and the administrators in their rights, and a hosts.toml that others can write to refused. `check.cmd` opens the list once and closes
  it with Ctrl+Q, so the Arm laptop says whether that works there.
  On the Arm laptop `check.cmd` shows and closes it, too.
  The page of the vaults (Tab) was checked there as well: a test, a new vault, the favourite and a removal as `bssh vault ...` in the
  same window, Ctrl-C at the question of a vault, and the inverted row with 16 colours and with none; a KeePass file on the page,
  `bssh vault link` and `bssh vault scan` from there, and the password of a host in the form. With the vaults' second stage in the
  same program, `cockpit.py`, `focus.py`, `vault.py` and `saved.py` ran there whole, four cases at a time: 19, 8, 22 and 15 cases.
  All were good but one, once: after the first test of a vault the page did not come back within ten seconds of Enter. The same four
  cases passed six more times, and that step a hundred times, alone and in four windows at once, so the cause is not known.
  The window's title: on the Arm laptop the tab was still called `bssh` after the list. The list names the window no more on Windows.
  Tried in the pseudo console with a copy that asked the console for its title (`GetConsoleTitleW`) and set it again: the console passes a
  title on to the terminal when it paints next, only the last one, and never the one that it began with. So neither that title nor an
  empty one reaches the terminal for certain when the shell sets its own right afterwards, and nothing set is the only thing that leaves
  nothing behind. The case `the title of the window comes back` checks it there, also with a session between. What a session does at
  its end, an empty title as a sequence of its own, which the console passes on as it is (below), was not tried for the list.
  **Not checked:** the other keys of the list on Arm; a real Windows Terminal window by a test (the VM has a pseudo console, which keeps the list's question about the colour
  of the ground to itself, so a light scheme was only tried with `BSSH_THEME=light`); the console before Windows Terminal with its own
  font; Ctrl-Break. **Known:** when the list itself is killed, its screen stays in the window. To build there, the machine needs the
  Blood packages `tui`, `terminal` and `ui.tokens` and what they need in its cache (`package.lock` names them): the release archive
  has only the repository's own files, and the VM got them as copies from the Linux cache.
- **In a session** (the title, `Ctrl+]` and its two pages, cli.md section 15) on Windows x64, in a pseudo console of the VM, 2026-12-30:
  `client/windows/run.py focus.py` runs the cases of Linux there. Checked there: `Ctrl+]` with `d`, `s`, `?`, alone and twice; the two
  pages on the other screen at every size of the test, with the shell afterwards as it was; a program that has the other screen itself;
  what the server writes while a page is open; leaving and coming back, also with a forwarded connection open; the line and the title
  while the server does not answer and when it answers again; nothing of it with `--as-ssh`, `TERM=dumb`, and what `-e none` and
  `-e ^]` leave of it; Ctrl+5 for `Ctrl+]`, as the console reports that key (`own.py keys`). The pseudo console passes the title on in the older form (`OSC 0`) and the two sequences that put a title
  aside and bring it back as they are.
  Also checked there: how long an answer took and by how much the answers differ, over a path that holds each packet back, to our server
  and to sshd; a title that a program on the server gives the window, with bssh's words behind it (the pseudo console passes on the
  title that is there when it paints, so not each of them is seen).
  The title after a session that was started in `cmd` and in PowerShell 5.1 there: the name of the server does not stay. The empty
  title and the sequence that brings the old one back reach the terminal as bssh wrote them, in that order, and the console itself has
  its title of before again (`[Console]::Title` says the same before and after). Under `cmd` a terminal that keeps titles then shows
  `cmd.exe - bssh ...`, which is cmd's own: cmd names the window after each program that it runs, and the console does not pass on the
  title that cmd sets when the program has ended. `ping` leaves the same behind. So nothing was changed for it.
- **The panel beside the shell** (cli.md section 15.1) on Windows x64, in a pseudo console of the VM, 2026-12-31:
  `client/windows/run.py focus.py` runs the cases of Linux there, all of them with the panel too. Checked there: the panel from the start
  and with `Ctrl+]` `p`, the width that the server is told, the window that is too narrow and grows, the choice that is remembered in
  `%LOCALAPPDATA%\bssh\panel`, and `panel` in hosts.toml; the wheel, a page back with the keys, a drag that selects in the shell only
  and puts the text into the clipboard of Windows (`Get-Clipboard` says what was selected, also two rows), the right button that types
  what the clipboard has, the mouse for a program that asks for it, a paste with its marks; `vi`, `less` and `nano` beside the panel,
  as the same window without the panel shows them; a lost connection, a jump host, the pages over the panel, leaving, the end and a
  session that is attached with the panel; the pictures at every size of the test. `cockpit.py` ran there whole after it, 19 cases.
  **Not checked:** the stream of random sequences against the other window, which is only compared on Linux: in the VM the other
  window is the console of Windows, and that reads some of them in its own way (italics, to begin with); a real Windows Terminal
  window, where the mouse, the wheel, `OSC 52` and the right button are the terminal's to report; the Arm program, which builds
  (`--target windows-arm64`) and was not run. **Seen there, with and without the panel:** when a line is typed faster than a person
  can and a wide sign meets the end of the row, the shell on the server shows that row wrong while it is typed. Every byte arrives
  as it was typed (253 of 253 in a line with `ç`, `ã` and CJK signs); the console hands over one key at a time, and the shell there
  paints as they come.
  **Not checked:** Arm; a real Windows Terminal window or the older console window, so not whether those keep titles and what they
  draw for an empty one; bssh called by the name `ssh`, and input or output of a pipe (both are checked on Linux only); a key from a vault on the page.
- **`Ctrl+]` on other keyboards** (cli.md section 15) on Windows x64, in a pseudo console of the VM, 2026-12-31: `own.py ctrl_with_the_bracket`
  sends keys as Windows Terminal does. The VM has a Brazilian ABNT2 layout, so this one is the real case: the key of the `]` and that
  of the `\`, with Ctrl coming up first, the next key early, a key that is held, a paste while Ctrl is down. For a German, a Czech and an
  American layout the test tells bssh.exe what the layout has (`BSSH_TEST_KEYBOARD`, which only a test can set). What each of the 218
  layouts of Windows has was read from its own files. **Not checked:** a real keyboard in a real window, another layout than the
  Brazilian one in use, a change of the layout during a session, the console before Windows Terminal, Arm.
- **Ctrl+S on Windows.** bssh.exe asks for a terminal on the server that does not hold its output at Ctrl+S (`IXON` off): a console
  has no such thing, and a shell that stands still until Ctrl+Q looks dead. Checked in the VM, 2026-12-30, with `client/windows/run.py
  own.py ctrl_s`, through sshd and through our server: `stty` there says `-ixon`, bash searches forward with the key, a program that
  reads keys gets it, nano saves with it, and vi goes on writing after it. `check.cmd` says on any computer whether bssh.exe asked for
  that. **Not checked:** a real server from the Arm laptop.
- **`vcruntime140.dll`**: every Windows build of ours needs it, x64 too, and a fresh Windows may lack it. The
  release ships it next to the program.
- **Our code:** no x86-only instructions in Blood or in the C shims without a portable path, and no reliance on
  x86's strong memory order.
- **Every test run** also generates code for `windows-arm64`, so that a break shows at once.
- **Release condition:** `check.cmd` passes and a login works on a real Windows on Arm computer. The x64 test VM
  builds the program; it cannot run it.
