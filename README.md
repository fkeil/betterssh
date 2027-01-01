<img src="assets/icon.svg" width="64" height="64" alt="">

# BetterSSH

**`bssh` is used like `ssh`, and your shell survives the network.** Close the laptop, change from Wi-Fi to the phone, lose the
connection in a tunnel: the session goes on where it was.

```
bssh user@server
```

- **Nothing new to learn.** Same command, same options, same `~/.ssh/config`, keys and `known_hosts`.
- **Works with the servers you have.** `bssh` talks to any SSH server, and any `ssh` client can log in to `bssh-server`. Between the two
  of them the session outlives its connection.
- **A list of your hosts**, jump hosts, a side panel with the state of the link, keys and passwords from your vaults, and an optional
  second factor.
- **Linux and Windows** (Intel/AMD and Arm). The server runs on Linux.

![The list of hosts: groups, a server behind a bastion, a session that was left running](docs/images/hosts.png)

**[Read the guide](docs/guide/README.md)**: installing, the first connection, the list of hosts, sessions that you leave and come back
to, jump hosts, the remote desktop, vaults, and what to do when something does not work.

[Why](#why-we-built-it) · [Install](#install) · [Usage](#usage) · [Jump hosts](#jump-hosts-bastions) · [Sessions](#leave-a-session-and-come-back) ·
[Vaults](#keys-and-passwords-from-a-vault) · [Second factor](#a-second-factor) · [Server](#the-server) · [Status](#status) ·
[Contributing](CONTRIBUTING.md) · [Licence](#licence)

## Why we built it

An `ssh` session is tied to one network connection. When that connection goes, so do your shell and everything in it.

The picture shows one session of `bssh`. The network goes away for some seconds, somebody types on, and everything arrives:

![A session loses its connection, says so in the top row, and goes on by itself](docs/images/resume.gif)

### `htop` over `ssh` and over `bssh`

The same `htop`, renewed every second, at the same time over OpenSSH's `ssh` and over `bssh`, each with a network of its own that behaves the same. The network
is gone for 20 seconds and comes back:

![After 20 seconds without a network, htop moves again after about one second with bssh, and after about 19 seconds with ssh](docs/images/htop-outage.svg)

| | `ssh` | `bssh` |
| --- | --- | --- |
| **The network is back after 20 s:** htop moves again after | 18.7 s | **0.9 s** |
| **Your computer gets another address** (Wi-Fi to phone, VPN): htop moves again after | never: the session is lost | **0.4 s** |
| **Traffic of one minute of `htop`,** good network | 976 packets, 243 kB | **573 packets, 211 kB** |
| mobile network | 906 packets, 234 kB | **638 packets, 215 kB** |
| bad network | 744 packets, 229 kB | **600 packets, 224 kB** |
| **Jitter:** by how much the pictures come unevenly, good / mobile / bad network | 2 / 11 / 29 ms | 2 / 9 / 36 ms |
| **Packets for one key pressed,** good network | 112 | 14 |
| **From a key to its answer,** good / mobile / bad network | 34 / 99 / 304 ms | 23 / 88 / 226 ms |

What this says, and what it does not:

- **Coming back is the reason for bssh.** `ssh` waits for the old connection, whose tries come ever more seldom, and it has nothing if your address has changed.
  bssh opens a second connection as soon as the first one looks dead, and the session goes on in it.
- **Fewer packets, a little less data.** The pictures of `htop` themselves are the same size, so most of the data is, too.
- **Half the data, if you ask for it.** `bssh -C` compresses what programs write: 138 instead of 280 kB for a minute of `htop`, measured side by side in a
  run of its own ([bench/results-compression.txt](bench/results-compression.txt)); `ssh -C` took 205 kB there. It is off by default, because somebody who watches
  the line learns a little more from it: [docs/cli.md](docs/cli.md#31-compression) says what.
- **Jitter is the same.** Both run over TCP, and the network decides it.
- **The keys are a trade.** `ssh` hides when you type: it sends keys in a fixed rhythm, with false ones among them. That is where its packets and its extra
  milliseconds come from. bssh does not do that yet, so somebody who watches the line can see when you press a key, though not which. With that switched off in `ssh`
  (`ObscureKeystrokeTiming=no`) both are alike: 16 and 18 packets for a key, 88 and 93 ms on the mobile network.

Each number is the middle of five runs, with OpenSSH 10.2. Good: 20 ms there and back. Mobile: 80 ms, uneven, 1 % of the packets lost. Bad: 200 ms, very uneven,
5 % lost. Packets and bytes are what the network card of the client counts, in both directions. The two rows about coming back were measured on the mobile network; `ssh`
was watched for 45 seconds after the change of address. It all ran in one virtual machine whose kernel plays the network: [bench/htop.py](bench/htop.py)
repeats it, and [bench/results.txt](bench/results.txt) has every run.

## Install

| | |
| --- | --- |
| Windows on Arm | [bssh-windows-arm64.zip](https://github.com/fkeil/betterssh/releases/latest/download/bssh-windows-arm64.zip) |
| Windows on Intel or AMD | [bssh-windows-x86_64.zip](https://github.com/fkeil/betterssh/releases/latest/download/bssh-windows-x86_64.zip) |
| Debian and Ubuntu on Intel or AMD, from the next release on | `bssh_amd64.deb`, and `bssh-server_amd64.deb` for the server |
| Any Linux on Intel or AMD, with the server | [bssh-linux-x86_64.tar.gz](https://github.com/fkeil/betterssh/releases/latest/download/bssh-linux-x86_64.tar.gz) |

**Windows.** Unpack the whole zip, double-click `install.cmd`, open a new terminal, and type `bssh`. bssh has no certificate of Windows yet,
so Windows may warn first: "More info", then "Run anyway". `check.cmd` tests whether everything
works on your computer; it needs no server and changes nothing.

**Linux.** Unpack `bssh-linux-x86_64.tar.gz`, and enter `./bssh install` in its folder. Needs glibc 2.34 or newer (Ubuntu 22.04, Debian 12)
and OpenSSL 3.

**Debian and Ubuntu** can have packages instead, for everybody on the computer: `sudo apt install ./bssh_amd64.deb`. Such a bssh does not
update itself: `bssh update` tells you of a new version and how to get it. `bssh-server_amd64.deb` puts the server beside `sshd` and does
not start it.

You need no administrator rights for the zip and the `tar.gz`. `bssh uninstall` removes bssh and leaves your settings and keys.

An installed bssh looks for a new version once a day, checks its signature, and uses it from the next start on. The line `update = "off"`
in `settings.toml` stops that. [docs/install.md](docs/install.md) says more: what Windows may ask, whom you trust, and what GitHub learns.

**From source.** Needs [Blood](https://blood-lang.org) 0.0.26, a C compiler and the headers of OpenSSL 3; Rust only for Keeper.

```
blood build bssh.main --release -o out/bssh
blood build server.main --release -o out/bssh-server
```

`./release.sh` makes the Linux packages, `windows/release.sh` both Windows packages, and `./test.sh` runs the tests.
[CONTRIBUTING.md](CONTRIBUTING.md) says what each of them needs.

## Usage

```
bssh                                  the list of your hosts
bssh user@server                      a shell
bssh -p 2222 user@server uptime       one command, with its exit status
bssh -J user@bastion user@inside      through a jump host
bssh -L 8080:localhost:80 server      a forwarded port
bssh -C user@server                   less traffic, on a slow line or one that you pay for
bssh sessions user@server             what still runs there
bssh attach user@server               back into it
```

`git`, `rsync` and `scp` can use it as well:

```
git config --global core.sshCommand bssh
rsync -e bssh -a site/ user@server:site/
scp -S bssh file user@server:
```

If `bssh` cannot do what an option asks, it says so and stops. It never quietly does something else.

### The list of hosts

`bssh` alone shows the hosts from your `~/.ssh/config` and `known_hosts`, which it only reads, and those that you add with `Ctrl+A`.
Type to search by name, address, user, group or tag.

| Key | |
| --- | --- |
| `Enter` | connect |
| `Ctrl+O` | connect to a typed `user@host` |
| `Ctrl+G` | the sessions that the server keeps for you |
| `Ctrl+T` | test whether the host answers |
| `Ctrl+A` `Ctrl+E` `Ctrl+R` | add, change, remove a host |
| `Tab` | the vaults |
| `Ctrl+Y` | the colour themes |
| `?` | all keys |

### In a session

The shell has the whole window, and copying, pasting, scrolling and the mouse work as with `ssh`. `Ctrl+]` and then a key is for bssh:

| Keys | |
| --- | --- |
| `Ctrl+]` `p` | shows the link in a panel beside the shell, and hides it. It stays as you left it |
| `Ctrl+]` `d` | leaves the session running on the server |
| `Ctrl+]` `s` | a page about the session: how to come back, the way there, latency |
| `Ctrl+]` `t` | the colour themes |
| `Ctrl+]` `r` | the remote desktop of the host, if it has one |
| `Ctrl+]` `?` | all keys |

![A shell with the panel beside it: state of the link, latency, jitter, and how to come back](docs/images/session.png)

### Themes

Catppuccin, Dracula, Nord, Gruvbox, Solarized, Tokyo Night, high contrast, no colour, or your own colours in a small file. `Ctrl+Y` in
the list, or `Ctrl+]` `t` in a session, shows each one at once while you choose. `bssh theme nord` does it without the list.

![The list of hosts in four themes: Tokyo Night, Gruvbox light, Dracula and Nord](docs/images/themes.png)

A theme colours only what is `bssh`'s own. Your shell keeps the colours of your terminal.
[How to make your own](docs/cli.md#16-themes).

### Graphical programs

`bssh -X server` shows the windows of programs that run on the server, on Linux with an X display. The server has to allow it (`X11Forwarding yes`). A short
loss of the connection does not close them. With `-X` these programs are kept away from your own; if your display cannot do that, as on many Wayland
desktops, bssh says so and leaves it off. `-Y` gives them everything: they can read your keys and your screen. `-X` does the same where your ssh_config has
`ForwardX11Trusted yes`, as with `ssh`; bssh says so in one line then.
[More](docs/cli.md#17-graphical-programs-x11)

### Remote desktop

If the host has a remote desktop (RDP: Windows, or `xrdp` on Linux), bssh finds that out by itself and the panel says `Desktop  Ctrl+] r`.
The key opens it in a viewer on your computer, through the connection that is there already: Remote Desktop Connection on Windows,
FreeRDP on Linux. No port to remember and no second command:

```
bssh desktop anna@server
```

does the same without a shell. Only your computer can use the way to it, the viewer asks for the password and bssh never sees it, and
the way is closed when the viewer or the session ends. [More](docs/cli.md#18-the-remote-desktop-of-a-host)

## Jump hosts (bastions)

A server that can only be reached through another one:

```
bssh -J anna@bastion.example.com anna@10.0.4.12
```

Or write it down once, in `~/.ssh/config` as for `ssh`, or in the list with `Ctrl+A` in the field for the way through:

```
Host db1
    HostName 10.0.4.12
    User anna
    ProxyJump anna@bastion.example.com
```

Then `bssh db1` is enough. Several jump hosts are separated by commas, up to eight.

![A shell on db1, reached through a bastion; the panel names the way](docs/images/bastion.png)

**The bastion sees only encrypted bytes.** Your key, password and code never go to it for the next server, no shell is opened there, and every
server on the way is checked against its own host key. Each may be a bssh server or an ordinary SSH server:

| Bastion | Target | When the network drops |
| --- | --- | --- |
| bssh | bssh | the session goes on |
| bssh | ordinary | the session goes on: the way to the bastion comes back, and the target only sees a pause |
| ordinary | bssh | bssh logs in to the bastion again, and the session goes on |
| ordinary | ordinary | the session ends, as with `ssh` |

So one bssh server as the bastion helps with every server behind it.

## Leave a session and come back

`Ctrl+]` `d` leaves the shell and its programs running on a bssh server, for 24 hours unless its administrator says otherwise. Come back from
the same computer or from another one:

```
$ bssh sessions deploy@web1
SESSION  STARTED         LAST USED   TERMINAL
9c41d7   12 min ago      in use now  120x40
03be5a   3 h 5 min ago   48 min ago  80x24
$ bssh attach deploy@web1 03be5a
```

The list of hosts remembers it too:

![The list of hosts says that a session on web1 goes on without you](docs/images/left.png)

After a login with plain `ssh`, `bssh sessions` and `bssh attach` work on the server itself.

## A key instead of the password

After a login with a password, bssh offers to make a key, puts it on the server, tries it on a connection of its own, and only then relies on it:

```
You logged in to anna@web1 with a password. A key is safer: nobody can guess it, and it never leaves you.
Use a key for anna@web1 from now on? (yes/no/never) [no] yes
```

`bssh key add user@server` does the same at any time.

## Keys and passwords from a vault

bssh can take keys and passwords from **Vaultwarden**, **Infisical**, **Keeper** (Secrets Manager) and **KeePass** files, so that they need not lie
around as files.

```
bssh vault add                              registers a vault: asks, tries it, and only then writes it down
bssh vault scan                             finds private keys without a passphrase, and moves those you choose
bssh vault save password --target anna@web1 keeps a password, with the user and the host it is for
bssh vault test                             checks certificate, login and reading
```

![The page of the vaults](docs/images/vaults.png)

A saved password goes only to the user and address it was saved for, and only to a server with the host key it had then. KeePass files are only read, never
changed.

## A second factor

A bssh server can ask for a code from an app on the phone besides the password or key. It is off until the administrator turns it on, for all or
only for some accounts. Setting it up takes one command:

```
bssh mfa setup user@server
```

<img src="docs/images/second-factor.png" width="620" alt="A QR code in the terminal, for the app on the phone. The secret in this picture belongs to nobody.">

bssh draws the QR code itself, so the secret goes to no other program. There are recovery codes for a lost phone. Plain `ssh` clients are asked for the
code as well.

## The server

`bssh-server` speaks ordinary SSH, so `ssh`, `scp`, `sftp`, `git` and `rsync` use it like `sshd`. To try it **beside** the running `sshd`, on port 2222, as root:

```
tar xf bssh-linux-x86_64.tar.gz && cd bssh-linux-x86_64
sudo sh install.sh            # sudo sh install.sh remove takes it away again
```

Then, from another computer: `bssh -p 2222 user@server`. By default a password counts only until the account has a key, and never for root.
[docs/server.md](docs/server.md) has all settings and says what is different from `sshd`.

## Status

BetterSSH is young, and its code has not been checked by an independent auditor. Keep another way into a server that matters.

| | |
| --- | --- |
| Client on Linux, on Windows for Intel/AMD and Arm | works |
| Server on Linux | works |
| macOS, and a server for Windows | not yet |
| Keeper | built with Keeper's own SDK, not yet tried with the real service |
| Agent forwarding, `-R`, `-D`, an own sftp server | not there: bssh says so if you ask for one |

## Documentation

| | |
| --- | --- |
| **[docs/guide](docs/guide/README.md)** | **the guide: how to use bssh and bssh-server, chapter by chapter, with pictures** |
| [docs/cli.md](docs/cli.md) | every command, option and screen |
| [docs/server.md](docs/server.md) | the server: installing, settings, what is not there yet |
| [docs/vaults.md](docs/vaults.md) | how bssh talks to each vault, and what each of them can see |
| [docs/auth.md](docs/auth.md) | passwords, keys and the second factor |
| [docs/protocol.md](docs/protocol.md) | the protocol between bssh and bssh-server |
| [docs/platforms.md](docs/platforms.md) | what was tested where |
| [docs/ROADMAP.md](docs/ROADMAP.md) | supported versions, and what is planned |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release |

Found a hole? Please [report it privately](SECURITY.md). Want to help? [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and
send a change. Everybody who takes part keeps to the [code of conduct](CODE_OF_CONDUCT.md).

The pictures here are real screens, with people and servers that do not exist: `docs/images/make.py` makes them.

## Licence

Copyright 2026 Fernando Keil. [Apache License 2.0](LICENSE): use it, change it and pass it on, also in products that you sell. Whoever passes it on has to
keep the [NOTICE](NOTICE), which names the author. [THIRD-PARTY.txt](THIRD-PARTY.txt) lists the work of others in it.

Created in [T3 Code](https://t3.codes).
