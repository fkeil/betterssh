# 1. Install

[Guide](README.md) · next: [The first connection](first-connection.md)

There are two programs. **`bssh`** is the client, for your own computer: Linux and Windows. **`bssh-server`** is the server, for Linux.
You can use either without the other: `bssh` talks to every SSH server, and every `ssh` client can log in to `bssh-server`. With both,
a session outlives its connection.

| Your computer | Download |
| --- | --- |
| Debian and Ubuntu on Intel or AMD: packages for `apt`, from the next release on | `bssh_amd64.deb`, and `bssh-server_amd64.deb` for the server |
| Any Linux on Intel or AMD (with the server in the same archive) | [bssh-linux-x86_64.tar.gz](https://github.com/fkeil/betterssh/releases/latest/download/bssh-linux-x86_64.tar.gz) |
| Windows on Intel or AMD | [bssh-windows-x86_64.zip](https://github.com/fkeil/betterssh/releases/latest/download/bssh-windows-x86_64.zip) |
| Windows on Arm | [bssh-windows-arm64.zip](https://github.com/fkeil/betterssh/releases/latest/download/bssh-windows-arm64.zip) |

Nobody needs administrator rights for the client. It goes into your own home, and only you have it then. Only the packages for `apt` are for
everybody on the computer, and need `sudo`.

## The client on Linux

```
tar xf bssh-linux-x86_64.tar.gz
cd bssh-linux-x86_64
./bssh install
```

It says where it put itself, and that it looks for a new version once a day ([chapter 12](updating.md)):

```
bssh: bssh 0.4.0 is installed: /home/anna/.local/bin/bssh
```

Then `bssh` works in every terminal. `bssh -V` says the version.

- Needs a 64-bit Intel or AMD processor, glibc 2.34 or newer (Ubuntu 22.04, Debian 12 and later) and OpenSSL 3.
- The files are in `~/.local/share/bssh`, and `~/.local/bin/bssh` leads to them. bssh changes no file of your shell. If `~/.local/bin`
  is not on your `PATH`, it says so and shows the line that puts it there.
- If somebody else could write to `~/.local`, `~/.local/bin` or `~/.local/share`, bssh does not install, names the directory and shows
  the command that repairs it.
- `install.sh` in the same folder is something else: it installs the **server**, as root (below).
- The unpacked folder is not needed afterwards.

### With apt, on Debian and Ubuntu

```
sudo apt install ./bssh_amd64.deb
```

Then `bssh` is there for everybody on the computer, as `/usr/bin/bssh`.

- **It does not update itself**, because its files belong to the package, and there is no apt repository of bssh. `bssh update` says whether
  there is a newer one and how to get it ([chapter 12](updating.md#a-bssh-from-a-package)). If you want one that keeps itself new, take the archive above.
- Take one of the two, not both. If you have used `./bssh install` before, enter `bssh uninstall` first: your shell would go on finding that one.
- The package `avahi-ui-utils` has a command `bssh` too, which looks for SSH servers in the local network. They cannot be there at the same
  time, so apt asks before it removes that one.

## The client on Windows

Which zip: Settings, System, About. "System type" says `x64-based processor` (Intel or AMD) or `ARM-based processor`.

1. Unpack the **whole** zip (right-click, "Extract All..."). Nothing works inside the zip itself.
2. Double-click `install.cmd` in the new folder. At the end it says what it has done.
3. Open a **new** terminal, and type `bssh`.

In a terminal, `.\bssh.exe install` does the same as step 2.

- bssh has no certificate for signing programs yet. So Windows may say "Windows protected your PC" before `install.cmd` starts: "More
  info", then "Run anyway". Do that only if the zip is from the [releases of this project](https://github.com/fkeil/betterssh/releases).
  To check the download yourself first: [install.md, section 4](../install.md#4-whom-you-trust).
- `check.cmd` in the folder tests whether everything works on your computer. It needs no server, changes nothing, and writes
  `bssh-check.txt`.
- The files are in `%LOCALAPPDATA%\Programs\bssh`, and the installer puts its `bin` on your own `PATH`. bssh is in the list of installed
  apps as "bssh (Better SSH)".
- Windows Terminal is the best window for it. The older console works, with square corners and fewer colours.

`bssh.exe` reads the same files as Microsoft's `ssh`: `.ssh\config`, `.ssh\known_hosts` and the keys in `.ssh` in your user folder. What
is different on Windows is in [cli.md, section 9](../cli.md#9-windows).

## Remove it

```
bssh uninstall
```

On Windows also "Uninstall" in the list of installed apps. One from the package goes with `sudo apt remove bssh`. Your settings, what bssh has noted, everything in `.ssh` and the logins of
vaults in the keychain stay. [More](../install.md#2-remove)

## The server

`bssh-server` runs on Linux. It speaks ordinary SSH, so `ssh`, `scp`, `sftp`, `git` and `rsync` use it like `sshd`, and it speaks bssh's own
protocol on the same port. The package for Linux has it, with a script that puts it **beside** the `sshd` that runs, on port 2222. So
`sshd` stays as it is, and remains your way back in.

As root, on the server:

```
tar xf bssh-linux-x86_64.tar.gz
cd bssh-linux-x86_64
sudo sh install.sh
```

Then, from your computer:

```
bssh -p 2222 anna@web1.example.com
```

What the script does, so that nothing is a surprise:

- copies `bssh-server` to `/usr/local/sbin`, and makes an account `bssh` that owns nothing, for the processes that talk to strangers;
- copies PAM's rules for `sshd` to `/etc/pam.d/bssh`, so passwords and accounts are checked as before;
- writes `/etc/bssh/server.conf` with one line, `Port 2222`, and a systemd service `bssh`, and starts it;
- uses the host keys in `/etc/ssh`, so it is the same machine to every client: a bssh that knows the machine from port 22 asks
  nothing for the new port.

It needs systemd and the PAM file of `sshd` (`openssh-server` installed). For `sftp` and `scp`, OpenSSH's `sftp-server` has to be there,
which comes with `openssh-server` too.

```
sudo sh install.sh remove       takes all of it away again; sshd is not touched
sudo journalctl -u bssh         the log of the server
```

**Two things are different from `sshd` from the first login on.** A password is good only until the account has a key in its
`authorized_keys`, and never for root. [server.md](../server.md) has every setting and the whole list of differences; the
[next chapter](first-connection.md#bssh-server-in-place-of-sshd) says how to put `bssh-server` on port 22.

### With apt, on Debian and Ubuntu

```
sudo apt install ./bssh-server_amd64.deb
sudo bssh-server -t
sudo systemctl enable --now bssh
```

The first line puts the server on the computer and **starts nothing**: it does not run, and does not start with the computer, before you enter the
third. `sshd` stays as it is. The settings in `/etc/bssh/server.conf` begin with port 2222. PAM's rules in `/etc/pam.d/bssh` are those that Debian has
for `sshd`. `sudo apt remove bssh-server` stops and removes the server, and `purge` takes the settings away as well.

The package and `install.sh` are two ways to the same. Where one is, the other refuses and says what to do first.

To try the server without root, as your own account and on a port of your own: [server.md, section 1](../server.md#1-try-it-as-an-ordinary-user).

> BetterSSH is young, and its code has not been checked by an independent auditor. Keep another way into a server that matters.

## From source

[CONTRIBUTING.md](../../CONTRIBUTING.md) says how to build both programs and run the tests.

---

[Guide](README.md) · next: [The first connection](first-connection.md)
