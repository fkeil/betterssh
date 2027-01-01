# Contributing to BetterSSH

Thank you for wanting to help. This page says how to build BetterSSH, how to test it, where things are, and how a change gets in.

**A security hole is not for a public issue or pull request.** Report it privately, as [SECURITY.md](SECURITY.md) says.

## Ways to help

- **Tell us what does not work.** An [issue](https://github.com/fkeil/betterssh/issues) with the version (`bssh -V`), your system, what you
  did and what happened. Take real names of servers, accounts and keys out of what you paste.
- **Try it where we could not.** [docs/platforms.md](docs/platforms.md) and the "Limits" at the end of the sections of
  [docs/cli.md](docs/cli.md) say what was never tried: other terminals and keyboards, a real X server on Windows, a real remote desktop,
  Keeper's real service, macOS. A report that something works there is worth as much as one that it does not.
- **Make the documents better.** The [guide](docs/guide/README.md) is for people who use bssh, the other files in `docs/` are the
  reference.
- **Change the code.** For anything larger than a repair, open an issue first and say what you have in mind, so that nobody builds
  something that cannot go in.

## What you need

| | For |
| --- | --- |
| [Blood](https://blood-lang.org) 0.0.26 | everything. `workspace.blood` names the version, and the scripts look for `blood` in `~/.blood/bin` |
| a C compiler, and the headers of OpenSSL 3 (`libssl-dev` on Debian and Ubuntu) | everything: the cryptography is OpenSSL's, behind a small C shim |
| Linux on a 64-bit Intel or AMD processor | building and testing. The Windows client is built on Windows (below) |
| Rust 1.88 or newer | only `bssh-ksm`, for vaults of Keeper. `ksm/rust.sh` puts one into `.rust/` here that nothing else uses. Without Rust everything else builds and is tested |

The first build gets the Blood packages that `package.lock` names.

## Build

```
export PATH="$HOME/.blood/bin:$PATH"
blood check                                           # everything compiles: a few seconds
blood build bssh.main --dev -o out/bssh               # the client
blood build server.main --dev -o out/bssh-server      # the server
```

`--release` instead of `--dev` takes longer and makes the programs that are given to others. Two variables matter for those:
`BLOOD_NO_RELR=1`, or the program needs glibc 2.36 and not 2.34, and `BLOOD_CPU=generic`, or it needs the processor of the computer
that built it. `./release.sh` sets both and makes the whole package for Linux, `out/bssh-linux-x86_64.tar.gz`, and with `dpkg-deb` the two for Debian and Ubuntu, `out/bssh_amd64.deb` and
`out/bssh-server_amd64.deb`.

Try your client without touching your own files: with `BSSH_TEST_HOME` set to a directory of yours that nobody else can write to, bssh
takes that for the home directory, with its own `.ssh`, settings and cache.

```
mkdir -m 700 /tmp/bssh-home
BSSH_TEST_HOME=/tmp/bssh-home out/bssh anna@web1.example.com
```

To try the server without root: [docs/server.md, section 1](docs/server.md#1-try-it-as-an-ordinary-user).

## Test

```
blood test                    # the unit tests of all packages
blood test client/plan        # those of one package
blood lint
./test.sh                     # everything: PASS at the end, or the name of what failed and the end of its log
```

`./test.sh` builds what it needs, runs the unit tests in both modes, looks for key material left in memory, compiles the C files with
`clang` and `gcc` with all warnings as errors, compiles the client for Windows on both processors, and runs the client and the server
against each other, against OpenSSH, and against servers of its own that stand for the vaults. Everything runs as your own account on
`127.0.0.1`, with throwaway keys and a throwaway home. It needs:

- `blood`, `clang`, `gcc`, `objdump`, `python3`, `openssl`, `git`, `rsync`, `setsid`;
- OpenSSH with its `sshd` and `ssh-keygen` (it is started as you, on a port of its own; no root);
- optional: Rust and Python's `cryptography` for the tests of Keeper, `Xvfb` for those of X11, and `dpkg` with `bwrap` for the packages for
  Debian and Ubuntu. Without them it says what it left out.

The logs are in `out/`, one for each part. It takes some minutes and uses every processor, so a test that waits for a time and not for
an event will fail on a busy computer one day: **wait for events**.

Each part is a script that runs alone, and most take a pattern for the cases to run:

```
BUILT=yes client/focus.py the_panel                   # the cases of a session whose names have "the_panel"
BUILT=yes client/cockpit.py theme                     # those of the list of hosts about themes
server/tests/daily.py out/bssh-server                 # what people do every day, with OpenSSH's tools
```

`BUILT=yes` takes the programs in `out/` as they are; without it the script builds them first. [docs/cli.md, section 7](docs/cli.md#7-tests)
and [docs/server.md, section 7](docs/server.md#7-tests) list the scripts and what each is for.

Not part of `./test.sh`, because they need more: `server/tests/machine.py out/bssh-server` and `client/passwords.py` run the server
as root with real accounts, in small virtual machines without a network. They need `qemu-system-x86_64`, `busybox` and a kernel that
you can read (`BSSH_TEST_KERNEL` names one). `release/deb_machine.py IMAGE...` installs the packages on whole Debian and Ubuntu systems.

**A change needs a test that fails without it.** For what is decided without the system (what a command line means, what a key does,
which text is safe to print) that is a unit test beside the code, in a file `*_tests.blood`. For what a person sees, it is a case in
one of the scripts, which drive the real program in a terminal of their own.

## The pictures

The pictures in the README and the guide are real screens of the real programs, with people and servers that do not exist.
`docs/images/make.py` makes them in a small virtual machine and draws them with Pillow:

```
./release.sh
docs/images/make.py out/bssh-linux-x86_64                       # all of them
docs/images/make.py out/bssh-linux-x86_64 docs/images panel     # one scene
```

If your change alters a screen that is in a picture, make the picture again and look at it. **No picture, example or test may have a
real host, account, address or key in it**: use `example.com`, the addresses that are reserved for documents (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`), and invented people like `anna`.

## The client for Windows

One source for Linux and Windows. What is different is in `client/os` (`windows.c`) and behind `std.os.windows()`.

`./test.sh` on Linux compiles the client for `windows-x64` and `windows-arm64` without linking it, so a change that does not compile
there shows at once. To link and run it you need an x64 Windows computer with Blood, Git and Visual Studio's C++ build tools with the
ARM64 libraries:

| On Windows | |
| --- | --- |
| `windows\openssl.ps1` | once: builds static OpenSSL libraries for both processors. Takes a good while |
| `windows\rust.ps1` | once, and only for Keeper: a Rust of its own |
| `windows\release.ps1` | builds `out\bssh-windows-x86_64.zip` and `out\bssh-windows-arm64.zip`; with `x86_64` or `arm64` only that one |
| `windows\test.ps1 PART` | one part of the checks on Windows |

`windows/release.sh` and `client/windows/run.py` do this from Linux, in a Windows virtual machine that they reach through a few helper
commands; the heads of the two files say what they expect. `client/windows/run.py focus.py` runs the cases of a Linux script with
`bssh.exe` there. The x64 machine builds the Arm program and cannot run it: `check.cmd` in the package is what says on a real Arm
computer whether it works.

If you cannot test on Windows, say so in the pull request. Somebody who can will.

## Where things are

Each directory is a Blood package, and its `package.blood` begins with what it is for.

| Directory | |
| --- | --- |
| `client/` | `bssh`, the program: it brings the parts below together |
| `client/plan/` | everything the client **decides**, without I/O: command line, `ssh_config`, host keys, logins, escape keys, every text it prints |
| `client/os/` | what the client needs from the system: the terminal, sockets, signals, files (C, for Linux and Windows) |
| `client/cockpit/` | the list of hosts |
| `client/panel/` | the session beside the panel: a terminal of bssh's own |
| `client/update/` | what a new version has to look like before anybody uses it |
| `server/` | `bssh-server`: one program that starts itself again for each of its processes |
| `server/rules/` | what the server decides: settings, limits, the messages between its processes |
| `server/os/` | everything of the server that is only for Linux |
| `native/`, `native/session/` | bssh's own protocol, without I/O: bytes and the time go in, bytes and events come out |
| `ssh2/` | SSH-2, client and server side, without I/O |
| `crypto/` | all cryptography: a C shim over OpenSSL 3 |
| `keys/`, `hostfiles/` | keys and signatures; `known_hosts` and `authorized_keys` |
| `vault/` | the vaults: `base`, `http`, and one package for each kind |
| `ksm/` | `bssh-ksm`, the helper for Keeper, in Rust |
| `windows/` | building, packaging and checking on Windows |
| `release/`, `release.sh` | version numbers and signed releases ([docs/install.md, section 5](docs/install.md#5-for-the-maker-of-the-releases)) |
| `smoke/`, `memtest/`, `ssh2pair/`, `ssh2drive/`, `nativedrive/` | only for tests |
| `bench/` | the measurements in the README |
| `docs/` | the reference, `docs/guide/` for users, `docs/images/` with the program that makes the pictures |

The rule that shapes most of it: **what is decided is apart from what is done.** The packages without I/O (`client/plan`, `native`,
`ssh2`, `server/rules`, `vault/base`) can be tested on every system in milliseconds, and the parts that talk to the system are small.
A change usually belongs into one of the first, with a thin piece in one of the second.

## Style

- **Plain words, short sentences**, in code, comments, messages and documents. Many readers of this project do not have English as
  their first language. Write "the server does not answer", not "connectivity has been interrupted".
- **A comment says why**, or what somebody cannot see from the line itself. It does not repeat the code. Every public function has a
  line of `///` that says what it is for.
- **What bssh says to a person is a whole sentence** that names what happened and, where there is one, what to do. Text that comes from
  a server is never printed as it is: the functions in `client/plan` that make it harmless are there for that.
- **bssh never quietly does something else.** If it cannot do what was asked, it says so and stops. A setting that is not understood is
  an error, never ignored, when it could have been meant to protect something.
- **Nothing new to learn** for whoever knows `ssh`: a short option has OpenSSH's meaning or none, and bssh's own options are long.
- **Secrets**: never an argument of a command, never in a log or with `-v`, wiped from memory after use. `memtest` looks for what is left.
- **The documents move with the code.** A change to what a person sees or types changes `docs/cli.md` (or `server.md`, `vaults.md`,
  `auth.md`) in the same pull request, and the guide where it says the same.
- Formatting: what `blood lint` accepts; four spaces; no line much longer than the ones around it. C compiles with `-std=c11 -Wall
  -Wextra -Werror` in both compilers. The Python of the tests keeps to the standard library, except where a script names
  what it needs (`cryptography`, Pillow).

## Sending a change

1. Fork the repository, and make a branch from `main`.
2. Make the change, with its test and its documents.
3. Run `blood check`, `blood lint`, the tests of what you touched, and `./test.sh` if you can. Say in the pull request what you ran
   and what you could not.
4. Commit in steps that each make sense alone. The first line of a message says what is true after the commit, with the part first:

   ```
   List of hosts: Ctrl+K opens the remote desktop of the chosen host
   ```

   Then an empty line, and below it why, and what somebody should know who reads this in a year.
5. If a user will notice the change, add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
6. Open a pull request against `main`; nothing goes there without one. Say what it changes for a user, how you tested it, and what is not tested.

A review looks at whether the change does what it says, whether it is tested, whether a person can understand what bssh says then, and
whether it opens a way in for somebody who should have none. Expect questions; they are not distrust.

## Licence

BetterSSH has the [Apache License 2.0](LICENSE). What you contribute goes in under the same licence, as its section 5 says, and you
state with it that it is yours to give. Code of others may only come in if its licence allows it, and then it is named in
[THIRD-PARTY.txt](THIRD-PARTY.txt); say so in the pull request.
