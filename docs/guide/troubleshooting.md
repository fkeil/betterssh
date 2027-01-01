# 13. When something does not work

[Guide](README.md) · before: [Updates](updating.md)

bssh says what is wrong in a sentence, and stops where it cannot do what you asked. This chapter lists what people meet most, by what
they see.

## First: ask bssh

```
bssh -V                               which version runs
bssh -v anna@web1                     says what it does, step by step
bssh -E bssh.log -v anna@web1         the same into a file, and nothing of it at the terminal
bssh -G web1                          what your files and options make of this host, without connecting
```

In a session, `Ctrl+]` `s` shows what the session has: the protocol, the way there, the second factor, X11, and what happens if the link
drops. On a server with `bssh-server`, the log is in the journal: `sudo journalctl -u bssh`.

## Installing and starting

| What you see | What it is, and what to do |
| --- | --- |
| `bssh: command not found` after `./bssh install` | `~/.local/bin` is not on your `PATH`. The installer said so and showed the line that puts it there. Open a new terminal afterwards |
| On Windows, `bssh` is not found after `install.cmd` | Open a **new** terminal: the ones that were open have the old `PATH` |
| "Windows protected your PC" | bssh has no certificate of Windows yet. "More info", then "Run anyway", if the zip is from the releases of this project ([chapter 1](install.md#the-client-on-windows)) |
| bssh says that another `bssh` comes first on the `PATH` | An older one that you put there by hand. Take that folder off the `PATH` |
| `bssh install` stops and names a directory | Somebody else may write to it. It shows the command that repairs it |
| The program does not start on an old Linux | It needs glibc 2.34 (Ubuntu 22.04, Debian 12) and OpenSSL 3 |
| `check.cmd` shows a line that is not ok | Send `bssh-check.txt` with an [issue](https://github.com/fkeil/betterssh/issues) |

## Connecting

| What you see | What it is, and what to do |
| --- | --- |
| bssh names an option and stops (`-A`, `-R`, `-D`, ...) | That option is not there. bssh never quietly does something else. The list: [cli.md, section 3](../cli.md#3-options) |
| `bssh does not support ProxyCommand, which applies to this host` | Write `ProxyJump HOST` for that host in `~/.ssh/config` instead ([chapter 6](jump-hosts.md)) |
| bssh stops at a line of `~/.ssh/config` | An option that decides where the connection goes and that bssh cannot follow. It names the file and the line. What counts: [cli.md, section 4](../cli.md#4-ssh_config) |
| `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!` | The server shows another host key than the one in `known_hosts`, as with `ssh`. Find out why before you take the old line out |
| `bad permissions. Private key files must belong to you ...` | The key file can be read by others, so bssh ignores it. It shows the commands that put that right |
| The password is right, and the server says no | On a `bssh-server`, a password is good only until the account has a key, and never for root. Its log says so. Use the key |
| A second factor is asked for and the codes are refused | The clock of the server or of the phone is wrong. A recovery code still works ([chapter 10](second-factor.md)) |
| A script stops where a person would be asked | With `BatchMode=yes` or without a terminal nothing is asked: bssh fails with a message. Use a key; for a second factor the administrator exempts the account |

## In a session

| What you see | What it is, and what to do |
| --- | --- |
| The output stands still, keys seem dead | `Ctrl+S` made the terminal on the server hold its output. **`Ctrl+Q`** lets it go on |
| `bssh: no answer from web1 for ...` in the top row | The network is away. Wait, or press a key to try now. `~` `.` at the start of a line gives up ([chapter 5](coming-back.md)) |
| The session ended when the network dropped | The server is an ordinary SSH server: `Ctrl+]` `s` says `Protocol  SSH`. Only a `bssh-server`, at the target or as a jump host, keeps sessions |
| `Ctrl+]` does nothing | On a keyboard where `]` needs AltGr: **`Ctrl+5`**. With `-e none`, or called as `ssh`, bssh takes no keys for itself |
| `Ctrl+]` `d` says that the session cannot be left running | An ordinary SSH server, or a `bssh-server` whose administrator keeps none |
| The panel does not come | The window is narrower than 90 columns. `Ctrl+]` `s` shows the same on a page, and the panel comes when the window grows |
| With the panel open, a selection is not in the clipboard | The terminal does not let programs set the clipboard (GNOME Terminal, Konsole). Select with Shift held, or close the panel |
| With the panel open, the terminal's own search and scrollback are empty | bssh draws the shell itself meanwhile. Scroll with the wheel or `Ctrl+]` `PgUp`; after closing the panel everything is in the terminal's scrollback |
| After `kill -9` of bssh the terminal looks broken | `reset` puts it right |

## Coming back

| What you see | What it is, and what to do |
| --- | --- |
| `bssh attach` prints a list and asks for a name | There are several sessions and it is not clear which one you mean. Name one: `bssh attach HOST 03be5a` |
| bssh asks whether to take a session over | Another client is in it, maybe your own on another computer. `yes` puts that one out |
| The session is not in the list any more | It ended: its shell ended, nobody came back within the time that the server keeps it (24 hours unless set otherwise), or the server was restarted while nobody was connected |
| `bssh sessions` says that the server cannot do this | An ordinary SSH server |

## Graphical programs and the remote desktop

| What you see | What it is, and what to do |
| --- | --- |
| `X11 is off: ...` | The sentence names the reason: the server's settings, your key's line, no `xauth`, no `DISPLAY`, or no untrusted access ([chapter 7](forwarding.md#when-it-does-not-work)) |
| A program says that it cannot open the display after `bssh attach` | Graphical programs show their windows only in the session that was begun with `-X`. Begin a new one |
| The panel has no line `Desktop` | Nothing answered like a remote desktop at port 3389 of the host within five seconds, or `desktop = false` is set. `Ctrl+]` `r` asks again and says why |
| `No remote desktop answers on web1: nothing listens at port 3389 there.` | None runs there, or at another port: `desktop_port` ([chapter 8](desktop.md)) |
| bssh says the address and that it found no viewer | Install FreeRDP, or give the address to a viewer of your choice |
| The viewer ends at once | `bssh desktop HOST` gives it the terminal, so you see what it says |

## Vaults and updates

| What you see | What it is, and what to do |
| --- | --- |
| A vault cannot be reached at a login | bssh says so and goes on with your other keys and the password. `bssh vault test` shows which step fails: certificate, login or reading |
| The saved password is not sent | The server has another host key than when it was saved: bssh shows both and asks. Without a terminal it is never sent |
| bssh does not update itself | Only a bssh that `bssh install` has installed does. `bssh update --check` says what went wrong the last time. Behind a proxy it does not work ([chapter 12](updating.md)) |

## The server

| What you see | What it is, and what to do |
| --- | --- |
| The service does not start | `sudo /usr/local/sbin/bssh-server -t` says which line of the settings is wrong. An unknown keyword is an error |
| Everybody is refused | PAM's file is missing (`/etc/pam.d/bssh`), or, with a second factor, its store is missing or damaged. The log says why |
| `sftp` and `scp` do not work | OpenSSH's `sftp-server` has to be installed: the server has none of its own yet |
| Sessions were gone after an update | A restart ends the sessions that nobody is connected to ([chapter 12](updating.md#updating-the-server)) |

What is not there yet, in one place: the table "Status" in the [README](../../README.md#status), and
[server.md, section 6](../server.md#6-not-there-yet).

## Still stuck

Open an [issue](https://github.com/fkeil/betterssh/issues) with the version (`bssh -V`), your system, what you did, and what happened.
The output of `bssh -v` helps; please take real names of servers, accounts and keys out of it first.

**A security hole is not for a public issue.** Report it privately, as [SECURITY.md](../../SECURITY.md) says.

---

[Guide](README.md) · before: [Updates](updating.md)
