# Better SSH: the command line

**The rule: whoever knows `ssh` already knows `bssh`.** Replace `ssh` with `bssh` and the command means the same.
If bssh cannot do what an option asks, it says so and stops. It never quietly does something else.

This is the reference. The [guide](guide/README.md) has what one needs first, chapter by chapter and with pictures.

```
bssh user@server                      a shell, as with ssh
bssh server                           user, port and key from ~/.ssh/config
bssh -p 2222 user@server uptime       one command, exit status passed on
bssh                                  no arguments, in a terminal: the host list
bssh sessions user@server             what goes on there without you
bssh attach user@server               back into it
bssh mfa setup user@server            a second factor for the account there
bssh desktop user@server              its remote desktop in a viewer here (section 18)
bssh install                          puts bssh where every terminal finds it (install.md)
bssh update                           gets the new version, which an installed bssh does by itself as well
```

## 1. Servers you already use

Nothing to import, register or convert. For `bssh user@server`, bssh uses what `ssh` uses:

| | Source |
| --- | --- |
| Known servers | `~/.ssh/known_hosts` and the system file (protocol.md 4.9). A server `ssh` knows gives no question. |
| Home directory | that of the account, as in `ssh`, whatever `$HOME` says. For bssh's own tests `BSSH_TEST_HOME` names another one. It must belong to the user, and nobody else may write to it, or bssh does not start; for root it is ignored |
| Host aliases | `~/.ssh/config`, then `/etc/ssh/ssh_config` (section 4) |
| Keys | the key that bssh made or saved for exactly this login, in a vault (section 14) or in `~/.ssh`, then the ssh-agent, then `IdentityFile` or the usual files in the order of `ssh` (`~/.ssh/id_rsa`, `id_ecdsa`, `id_ed25519`) |
| Port | 22, or what the config or `-p` says |

- The server decides the rest: a bssh server gets the bssh protocol with resume, any other server ordinary SSH
  (protocol.md 3). The user types the same command for both.
- A first connection to an unknown server shows the fingerprint and asks, like `ssh`; the answer is written to
  `~/.ssh/known_hosts`, so `ssh` knows the server afterwards too. While you decide, no connection is held open: bssh
  connects again after the answer and insists on the same key.
- bssh keeps in `~/.cache/bssh/native_hosts` (or under `$XDG_CACHE_HOME`) which servers have proven to speak its protocol,
  in the format of `known_hosts`. With them it does not wait for the server's first line. Deleting the file costs a moment and
  nothing else. bssh uses it only if it is a plain file, no link, that belongs to the user and that nobody else can write to, in
  such a directory; `~/.cache` itself may be a link. If such a server suddenly speaks ordinary SSH only, bssh says so in one line and goes on (protocol.md 3.3).
- If the bssh protocol fails with a server that offers it, bssh reports the error. It does not fall back to ordinary SSH.
- Vaults, hosts.toml and offers to save a login are additions. Without them everything above works. An offer comes
  only in an interactive session and can be turned off for good.
- The other direction works as well: an ordinary `ssh user@server` connects to a bssh server.

## 2. Host or subcommand

bssh has commands of its own: `attach`, `sessions`, `key`, `vault`, `mfa`, `desktop`, `scp`, `sftp`, `theme`, `install`, `uninstall`, `update`, `help`, `version`.

- They count only as the **very first** argument. After any option, or with `user@`, a word is a host:
  `bssh me@vault` and `bssh -- vault` connect to a host named `vault`.
- If such a word is also a host alias in ssh_config or hosts.toml, the subcommand still runs, and one line on
  stderr says how to reach the host.
- **Called as `ssh`** (alias, link or copy of the program with that name), bssh has no subcommands and no host
  list. Every word means what it means to `ssh`, and no arguments prints the usage text. For an alias, which
  the program cannot see, use `alias ssh='bssh --as-ssh'`.
- bssh never replaces the system's `ssh` by itself. Doing that is the user's choice.

`install`, `uninstall [--wait]` and `update [--check]` are about bssh itself, and install.md has everything about them. `--wait`, which `install` knows as well, waits for Enter at the end, for a window that closes with the program. After an update the next `bssh` that a person starts for a
shell or for the list says one line, `bssh is now 0.2.0`, before the server has said anything. Nothing about updates ever appears in a session, in a command (`bssh host uptime`), with `BatchMode`, when bssh is called as `ssh`, without a terminal for the keyboard and the messages, or with `-q`.

## 3. Options

Short options have OpenSSH's meaning or none. bssh's own options are always long (`--password`, `--as-ssh`).
`--panel` and `--no-panel`, for the panel beside the shell of a session (section 15.1), `--x11-clipboard` and `--no-x11-clipboard`, for the clipboard of
Windows (section 17), and `--desktop-clipboard` and `--no-desktop-clipboard`, for that of a remote desktop (section 18), are the first words after `bssh`, in any order.
Options can be joined and can carry their value as in OpenSSH (`-tt`, `-p2222`, `-oPort=2222`), and are also
read after the host name, up to the command.

| Options | v1 |
| --- | --- |
| `-p` `-l` `-i` `-F` `-o` `-L` `-N` `-n` `-t` `-tt` `-T` `-s` `-e` `-E` `-q` `-v` `-4` `-6` `-b` `-G` `-V` | As in OpenSSH. `-V` prints bssh's own version. |
| `ssh://user@host:port` | Accepted |
| `-a` `-k` | Accepted. They switch off things bssh does not have. |
| `-X` `-Y` `-x` | Windows of graphical programs of the server on this computer: with limited rights, with full rights, not at all. See section 17 |
| `-C` | Compression of what programs write, see section 3.1 |
| `-J [user@]host[:port][,...]` | As in OpenSSH, see section 6 |
| `-W host:port` | As in OpenSSH: stdin and stdout go to that place, as the server reaches it, and no program is started. Implies `-N`, `-T`, `ExitOnForwardFailure` and `ClearAllForwardings`. Good for a `ProxyCommand` of another program. A socket file instead of `host:port` is refused. |
| `-A` `-R` `-D` `-w` `-f` `-g` `-M` `-S` `-O` `-I` `-K` `-c` `-m` `-B` `-P` `-Q` | Stop with exit 255 and name the option |

Escape keys after Enter are OpenSSH's: `~.` disconnects, `~?` lists them, `~~` sends one `~`. On a bssh server
`~d` detaches: the session goes on without bssh for as long as the server keeps it (section 10). Without a terminal, or where the
server keeps no sessions, `~d` goes to the program like any other key, and `~?` does not list it. At a terminal bssh has `Ctrl+]` as a
second key of its own, which works anywhere in a line (section 15); `-e none` switches both off.

### 3.1 Compression

bssh can have what programs write compressed on its way from the server. **It is off unless you ask for it.** The first of these that says something counts:

| | |
| --- | --- |
| `-C`, or `-o Compression=yes` or `no` | for this call |
| `compression = true` or `false` in the entry of the host in `hosts.toml` | for that host: the entry with the name that was called, or else the first one with its address and port |
| `compression = true` or `false` in `hosts.toml` in front of the first entry | for all hosts |
| `Compression yes` or `no` in ssh_config | as there |

A line in `hosts.toml` that says neither, such as `compression = "no"`, counts as `false`, and bssh says so: what stands behind it is not asked then. The same goes for a
`hosts.toml` that is there but cannot be used, because it cannot be read or others may write to it or its directory. Without a `hosts.toml` ssh_config decides.

**What you get:** less traffic. With `htop` about half of it, with plain text about a quarter. That pays on a slow line, or one where you pay for
volume. On a fast network it changes nothing that you would notice, and bssh stops it there by itself.

**Why it is off:** somebody who watches the line sees how long each piece of output is, never what is in it. Of compressed output the length says a
little more. With the usual ways of compressing, such as `ssh -C` before OpenSSH 10.6, it can be enough to find out a password or a token that is on your screen, for
somebody who watches the line and also gets text of their own onto the same screen, by a line in a log for example. bssh compresses in a way that does not allow
that: it never compares one text with another, only colours, movements of the cursor, blanks and boxes. That is why it saves much less than it could. The `ssh -C` of today avoids the danger in another way; it saves more
than bssh with plain text and less with full-screen programs.
What is left is less, but not nothing. Somebody who watches the line learns

- that you asked for compression;
- roughly how many capitals and signs are among the letters of each piece of output. Long output goes in pieces of 32768 bytes. Who can make the same
  secret come again and again, with more or less text in front of it, can learn this for its parts as well, and in the end which of its characters are
  capitals or signs, but not which letters they are;
- how long a name or a token in a table is, although the table fills it up with blanks to a fixed width. Without compression the blanks hide that;
- more about the layout of what you see: whether a picture looks like the one before.

Binary data are not protected at all, such as a file that is no text and that `cat` writes to the terminal. [protocol.md](protocol.md) 6.6 has all of it exactly,
with measurements. If you do not need less traffic, there is no reason to tell anybody even that.

What you type is never compressed, nor are files (`scp`, `sftp`) and forwarded connections. It works only with a bssh server, and only if its administrator
has not forbidden it. A session that was started before the server got the update that brought compression refuses to be attached with `-C`; without `-C` it
works as before. `-v` says whether output comes compressed, and why not. With an ordinary SSH server bssh never compresses. On the page of `Ctrl+] s` and
in the panel a line `Received` then says how much of that came over the line, beside `Shown`.

## 4. ssh_config

A `ProxyCommand` or `Match` somewhere in the file is no reason to stop.
Many systems ship such lines for other hosts: Ubuntu's own files do. bssh reads the files as OpenSSH does (first
value wins, `Include`, patterns) and then looks only at what **applies to this host**:

| Option that applies to the host | bssh |
| --- | --- |
| `HostName` `Port` `User` `IdentityFile` `IdentitiesOnly` `IdentityAgent` `UserKnownHostsFile` `GlobalKnownHostsFile` `HostKeyAlias` `StrictHostKeyChecking` `BatchMode` `ConnectTimeout` `AddressFamily` `BindAddress` `Compression` `LocalForward` `ClearAllForwardings` `RequestTTY` `RemoteCommand` `SendEnv` `SetEnv` `EscapeChar` `LogLevel` `HashKnownHosts` `PreferredAuthentications` `PubkeyAuthentication` `PasswordAuthentication` `KbdInteractiveAuthentication` `NumberOfPasswordPrompts` `ConnectionAttempts` `ExitOnForwardFailure` `SessionType` `StdinNull` `RekeyLimit` `RefuseConnection` `RequiredRSASize` `ServerAliveInterval` `ServerAliveCountMax` `ForwardX11` `ForwardX11Trusted` `ForwardX11Timeout` `XAuthLocation` | Honoured. The four about X11 are in section 17. The two `ServerAlive` options have no effect on the native protocol, which has probes of its own (protocol.md 7.3). `RequiredRSASize` below 2048 counts as 2048. |
| `RevokedHostKeys` | Honoured for a file with public keys, for both protocols. A binary revocation list (KRL), or a file that cannot be read: stop. |
| `Match` with `all`, `host`, `originalhost`, `user`, `localuser` | Evaluated |
| `Match` with anything else | Stop, name the line: bssh cannot know whether it applies |
| `ProxyJump` | Honoured, see section 6 |
| `ProxyCommand` other than `none` | Stop: connecting directly would take another route than the user set up. For the old form `ssh -W %h:%p HOST` the message suggests `ProxyJump HOST`. |
| `StrictHostKeyChecking no` or `off` | An unknown key is accepted as in OpenSSH. A **changed** key still stops, and so does an unknown key of a host covered by a `@cert-authority` line (protocol.md 4.9); both are stricter. |
| Algorithm lists (`Ciphers`, `KexAlgorithms`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`) | Honoured, see below |
| `CanonicalizeHostname` other than `no`, `KnownHostsCommand` other than `none`, `BindInterface`, `ForkAfterAuthentication yes` | Stop: they decide which host is meant, which key is right or which way the connection goes |
| Options for something bssh lacks: `ForwardAgent` `RemoteForward` `DynamicForward` `Tunnel` `LocalCommand` with `PermitLocalCommand yes` `CertificateFile` `PKCS11Provider` `SecurityKeyProvider` `CheckHostIP yes` `ObscureKeystrokeTiming` other than `no` | The connection is made without it, with one line on stderr |
| `GSSAPI*` `Control*` `TCPKeepAlive` `IPQoS` `AddKeysToAgent` `UpdateHostKeys` `VisualHostKey` `VerifyHostKeyDNS` `FingerprintHash` `NoHostAuthenticationForLocalhost` `Hostbased*` `EnableSSHKeysign` `KbdInteractiveDevices` `CASignatureAlgorithms` `SyslogFacility` `LogVerbose` `WarnWeakCrypto` `VersionAddendum` `ChannelTimeout` `EnableEscapeCommandline` `ProxyUseFdpass` `StreamLocalBind*` `TunnelDevice` `GatewayPorts` `PermitRemoteOpen` `Tag`, the other `Canonical*` options, and everything OpenSSH itself ignores as deprecated or unsupported | No effect on where or how safely the connection goes: ignored, one line with `-v` |
| An option OpenSSH knows that is in no row of this table | Stop and name it. A new OpenSSH option is never taken for harmless. |
| An option OpenSSH does not know | Error with file and line, unless `IgnoreUnknown` covers it |

**Algorithm lists.** bssh uses what is both in the user's list and in its own (protocol.md 13), in the user's
order, and stops if nothing is left. `+`, `-` and `^` change bssh's own list as they change OpenSSH's. Names that OpenSSH knows
and bssh lacks are left out, with one line with `-v`. The native protocol obeys the same lists:

| Native | Allowed when the list has |
| --- | --- |
| X25519MLKEM768 | `mlkem768x25519-sha256` |
| X25519 | `curve25519-sha256` or `curve25519-sha256@libssh.org` |
| ChaCha20-Poly1305, AES-256-GCM | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` |
| Host and user keys | the same SSH names |

`MACs` has no effect on native, which has no separate MAC.

An option given with `-o` follows the same table. A setting that switches a missing feature **off** is always
accepted silently.

hosts.toml keeps its place: command line first, then hosts.toml, then ssh_config.

## 5. Scripts and other programs

- With a command, or when input or output is not a terminal, there is no interface of bssh's own: no colours, no
  status line, no offers of a key (section 11). Only the remote program's bytes go to stdout.
- Questions go to the terminal device, messages to stderr. With `BatchMode=yes` or without a terminal nothing is
  asked: bssh fails with a message.
- A server that wants a code of a second factor cannot let a program in without a person. bssh says so and ends with 255. The administrator can
  exempt an account (auth.md A7.2).
- Exit status: that of the remote command, or 255 if bssh itself failed. If some of the output did not get to the file or pipe where it should go,
  the status is 255, whatever the command's own was: the disk is full, or whoever reads the pipe has left before the end. That holds for stdout and
  stderr, and for what `sessions`, `mfa status`, `vault list` and `-G` print. bssh says so for stdout, unless the reader has left.
- A message with text from the server takes one line of at most 1024 characters, so on a narrow terminal it can wrap.

These calls were recorded from the real programs on 2026-12-30 and must work unchanged:

| Program | Set up with | How it calls bssh |
| --- | --- | --- |
| git 2.53 | `GIT_SSH_COMMAND=bssh` | First `-G -o SendEnv=GIT_PROTOCOL -p 2222 git@host` to see whether options work, then the same without `-G` plus `git-upload-pack '/x.git'` |
| rsync 3.5 | `rsync -e bssh` | `-l user host rsync --server ...` |
| OpenSSH scp | `scp -S bssh` | `-x -oPermitLocalCommand=no -oClearAllForwardings=yes -oRemoteCommand=none -oRequestTTY=no -oControlMaster=no -oForwardAgent=no -p 22 -l user -s -- host sftp` |

## 6. Jump hosts

`bssh -J bastion user@inner` reaches `inner` through `bastion`. No protocol change: the client logs in to the
jump host, opens a forwarded channel to the next server (the channel type of `-L`), and makes a complete second
connection inside it. Several hosts, separated by commas, are passed in order; at most 8.

**Who can see what**

- Every hop has its own host key check under its **own** name and its own login. The target's key is never taken
  from, or vouched for by, the jump host.
- The jump host carries only encrypted bytes. No key, password, code or agent goes to it for the next hop.
- A stored password or code for one hop is offered only to that hop (vaults.md 10.1, 11.2). Every prompt names
  the server it is for.

**Settings.** As in OpenSSH, options on the command line belong to the target; only `-F` and `-v` also
apply to the jump hosts. Settings for a jump host come from hosts.toml or ssh_config. `ProxyJump none` and
`-J none` switch jumping off. Without `-J`, a jump host's own `ProxyJump` counts; a host that appears twice in the
chain is an error. If both `ProxyJump` and `ProxyCommand` apply, the first one in the file wins.

**The jump host's side.** The login needs port forwarding only: the client opens no shell there. A key with
`restrict,port-forwarding,permitopen="inner:22"` is enough. If the jump host refuses the channel, the message says
that the **jump host** refused, not the target.

**Mixed servers and resume.** Every hop can be a bssh server or an ordinary SSH server.

| Jump host | Target | When the network drops |
| --- | --- | --- |
| bssh | bssh | The outer connection resumes and the channel in it goes on (protocol.md Q11). While the outer one is down, the inner one's timers are paused and it dials nothing. |
| bssh | ordinary | The same: the target only sees a pause. It may close the connection itself if its own timeout is short. |
| ordinary | bssh | The outer connection and its channel are lost. The client logs in to the jump host again, which may ask the user, opens a new channel and resumes the inner session in it. |
| ordinary | ordinary | The connection is lost, as with `ssh`. |

The page about the session and the panel beside the shell (section 15) say which of these holds for the session at hand, and name
the hosts on the way.

While bssh logs in to a jump host again, everything of section 8 holds: the row at the top, `~.`, and a key that brings the next
try forward. If a password or an answer is needed, the question appears in the terminal, which is the program's again afterwards.
It comes on a line of its own, names the server that asks, and waits until no key was pressed for a second: what you were typing is
for the program on the target and does not become the answer.
Without a terminal nobody can be asked, and the session ends. So it does if the login is refused or the jump host shows another
host key.

After a longer outage a bssh target has let go of the inner connection by itself (after 8 s if it had output to
send). bssh then resumes the inner session through a new channel. That is normal and needs no user.

The question about an unknown host and the binding of saved passwords to a server key apply to each hop.

If the outer session cannot be resumed (expired, server restarted), a bssh target is reached as in the third row.
Ending the inner connection closes the outer ones. If the client is killed or the computer switched off, an
outer session can remain on the jump host until its time limit (protocol.md Q33); it holds no shell.

## 7. Tests

- A table of command lines and config files is resolved by both `ssh -G` and `bssh -G`; host, user, port, key
  files, known_hosts files, jump hosts and forwards must agree. No network is needed.
- The three calls of section 5 run against a bssh server and an OpenSSH server.
- Every option in OpenSSH's `readconf.c` is in exactly one row of the table in section 4. The test takes the names from
  the installed `ssh`'s source list, kept in the repository, and fails for a name without a row.
- Algorithm lists that leave one algorithm, none, or only unknown ones, for both protocols.
- Subcommand words as host names, and the program called as `ssh`.
- Sessions (section 10): `client/attach.py`, against the server of this repository. `client/windows/run.py attach.py` does the same with
  the Windows client. On the server itself (10.1): `client/here.py`.
- Vaults: `client/vault.py`, and `client/saved.py` for KeePass, `scan` and saved passwords, with servers of their own that behave like Infisical and Vaultwarden (platforms.md), and `client/keeper.py` with one that stands for Keeper (vaults.md 2.9).
- Keys (section 11): `client/register.py` with small test servers that check a password, `client/passwords.py` with bssh-server and sshd as root
  and real accounts in a small virtual machine, and `client/windows/enrol.py` with the OpenSSH server of Windows.
- The second factor (section 12): `client/factor.py` against bssh-server, over both protocols, with a reader of its own for the QR code and a search
  for codes and secrets in the client's memory. What passwords have to do with it is in `client/passwords.py`.
- Graphical programs (section 17): `client/x11.py`, against bssh-server and `sshd`, and `ssh` against bssh-server, with a display of its own (Xvfb where it is
  installed, else a small one in Python) and servers that break the rules. `bench/x11.py` measures how long a key takes while a window draws.
- The remote desktop (section 18): `client/desktop.py`, against bssh-server and `sshd`, with a port that answers like a desktop, or like something
  else, or not at all, and a script with the name of a viewer that notes what it was told; on Windows with the real `mstsc`. With
  `BSSH_TEST_HOME` bssh goes to no desktop but one whose `desktop_port` the test's hosts.toml names: what listens at port 3389 of the
  computer that the tests run on is not theirs to ask.
- Jump hosts: all four rows of the table with the network cut; a jump host that connects the client to a wrong
  target (must fail the host key check); a jump host that refuses the channel; two jumps.

## 8. When the connection is lost

With a bssh server the session outlives its connection. bssh connects again by itself, and nothing is lost or comes twice:
output, input, forwarded connections (`-L`, `-W`), graphical programs (section 17) and the exit status.

- **In a terminal** nothing is shown for a pause of less than three seconds. After that the top row says for how long the server
  has not answered. What you type is kept and sent later. When the connection is back the row says so for four seconds and then
  disappears, and the program gets a change of size, so that it paints the screen again. The window's title says the same (section 15).
- **A paste is never sent with a hole.** bssh keeps up to 4 MiB of what you type while the server does not take it. If that is not
  enough, it says so, keeps the whole lines it has, and drops everything after them with a bell. Once the server has got what was
  kept, and nothing was typed for a moment, bssh says that typing counts again. A pipe or a file as stdin just waits, also with `-tt`.
- **`~.` gives up**, also while there is no connection and however much was typed. Then the server cannot be told, bssh says so, and the session ends there
  after the server's time limit.
- **In scripts** nothing is shown without `-v`; the command only takes longer.
- A second connection is tried as soon as the first one looks dead, and the first that works carries on. After suspend, or when
  this computer's address changes, that happens at once. Tries come after 0.5, 1, 2, 4 and up to 30 seconds.
  In a terminal **a key brings the next try forward**, at most one try every 2 seconds.
- The server's name is looked up again for every try. bssh does not wait for that: the last address is tried at once, and a new
  one after it. A name server that is slow or fails stops nothing.
- A server with **another host key** at the same address is told nothing. bssh says so once and goes on trying.
- With a second factor and `MfaMaxAge` on the server, a session cannot come back by itself after that time, only with another login. bssh asks for the code in the
  same window and goes on with the session (section 12). A jump host that is lost for good is logged in to again in the same way.
- It ends with status 255 when the server has ended or forgotten the session, and when the time is over that the server keeps it. Behind a jump host the time of
  the target counts, however long the jump host would wait. If the server had not yet confirmed the command,
  bssh says that **nobody can tell whether it was started**; look before you repeat it.
- `-N` survives a lost connection only while a forwarded connection is open. Without one there is no session to come back to, and
  bssh ends, as `ssh` does.

With an ordinary server a lost connection is the end, as in `ssh`; `ServerAliveInterval` decides how soon that is noticed.

## 9. Windows

`bssh.exe` reads the same files as Microsoft's `ssh`, and is used the same way.

| | On Windows |
| --- | --- |
| `~` | `%USERPROFILE%`, so `%USERPROFILE%\.ssh\config`, `known_hosts` and the keys. `/` and `\` both work in paths |
| The system's files | `%ProgramData%\ssh\ssh_config` and `ssh_known_hosts`, only if an administrator owns them and nobody else can write to them |
| Servers known to be native | `%LOCALAPPDATA%\bssh\native_hosts` |
| Accounts never to ask about (sections 11 and 14), and the registered vaults (section 14) | `%APPDATA%\bssh\no_key_offer`, `no_password_offer`, `vaults.toml` |
| Whether the panel beside the shell was left open (section 15.1) | `%LOCALAPPDATA%\bssh\panel` |
| The installed program, and the setting for its updates (install.md) | `%LOCALAPPDATA%\Programs\bssh`, `%APPDATA%\bssh\settings.toml` |
| The hosts of the list (section 13), and which login has its key in a vault | `%APPDATA%\bssh\hosts.toml`; when a host was last used and which sessions were left, in `%LOCALAPPDATA%\bssh\recent_hosts` and `left_sessions` |
| Agent | `\\.\pipe\openssh-ssh-agent`, or what `SSH_AUTH_SOCK` or `IdentityAgent` says. The pipe must belong to the user, SYSTEM or an administrator |
| Key files | As in Microsoft's `ssh`: the owner is the user, SYSTEM or Administrators, and nobody else has access. Otherwise bssh does not use the key and prints the commands that put it right |
| `TERM` | `xterm-256color`, unless the variable is set |

**The window.** bssh does not clear the screen, has no screen of its own but for the pages of section 12, and leaves the mouse to the terminal: selecting, copying, pasting,
the wheel and scrolling back work as with `ssh`. A remote program that asks for the mouse gets it. If the connection dies while such a
program runs, bssh switches off what the program had switched on. With the panel beside the shell (section 15.1) bssh has the other
screen and the mouse while the panel is open: a drag copies into the Windows clipboard, and the right button pastes from it.

**Different from Microsoft's `ssh`**

- No `ProxyCommand` and no `-f`, as on Linux. `ProxyJump` works, and starts no second program.
- `~^Z` does nothing but say so: Windows cannot suspend a program.
- Ctrl+S does not stop the output of a session and Ctrl+Q is not needed to go on: bssh.exe asks the server for a terminal without that
  (`IXON` off in the terminal modes it sends), because no Windows console has it and there is no setting of the user to copy. The key goes
  to the program: bash searches forward with it, nano saves. On Linux and macOS the terminal there gets the settings of the user's own
  terminal, as with `ssh`.
- At a question, Ctrl-D ends the input as Ctrl-Z does.
- Ctrl-Break and a closed window end bssh at once, and the session on the server with it. Detach with `~d` first to keep it.
- The command that `~d` prints is quoted for `cmd` and PowerShell 7, with double quotes. The old Windows PowerShell 5.1 loses quotes *inside*
  of a word, as in `-o SetEnv=A="b c"`, whatever program it starts.

## 10. Coming back to a session

A session on a bssh server can go on without a client: after `Ctrl+]` `d` or `~d`, after the computer with the client is gone, or after a pause that was
too long for it. The server keeps it for its `ResumeTimeout`, 24 hours unless the administrator says otherwise.

```
$ bssh sessions server
SESSION  STARTED         LAST USED   TERMINAL
9c41d7   12 min ago      in use now  120x40
03be5a   3 h 5 min ago   48 min ago  80x24
$ bssh attach server 03be5a
```

**The commands.** `bssh sessions [option ...] HOST` and `bssh attach [option ...] HOST [SESSION]`. The options are those that lead to the
server (`-p`, `-l`, `-i`, `-J`, `-o`, `-F` and so on), and ssh_config counts as always. `-G -N -T -W -n -s -t` are refused, because nothing new is
started there; `sessions` refuses `-L` and `-e` too. `attach -L` opens new forwards. `-X` and `-Y` mean nothing to either: graphical programs show their windows
only in the session that was begun with them (section 17). With an ordinary SSH server both say in one sentence that it
cannot do this, and end with 255.

**Names.** A session is called by the first six digits of its handle, more if two begin alike. Any beginning that fits only one session
is enough. A handle opens nothing without the login.

**`sessions`** lists on stdout what this login may have, the newest first. The status is 0, also if there is nothing.

**`attach` without a name** takes the only session. If there are several, it takes the newest one that nobody is in, but only if it is also
the one that was left last, and says which one it took. In every other case it prints the list and asks for a name, with status 255:
bssh does not guess.

| What happens | What bssh does |
| --- | --- |
| Another client is in the session | Asks whether to take it over; graphical programs of the session lose their windows then. Without a terminal, with `BatchMode=yes` and for every answer but yes, it leaves the session alone: 255 |
| A third client was faster | Says so, waits a second and asks again |
| The session has ended | Says so: 255 |
| The connection is lost before the server has answered | The server knows whether the attach has counted. If so, bssh is in the session. If not, bssh says that the session was not touched, logs in and tries again, never by force without a new question |
| Another client takes the session away later | Says so: 255. bssh never goes back by itself |
| The session has more than one terminal | Refused. Only other clients can make such sessions, and this version shows one terminal |
| stdin is no terminal | Refused |

**The screen.** What was on it moves up into the scrollback. One line says how much is missing if the server has not kept
everything. Then comes the history, so that scrolling back works with it, and then the program is told a change of size and back, so that it
paints itself. From the history bssh takes out what would act on the terminal now instead of then: questions to it, bells, the title and the
clipboard, switching the scrollback off, and the drawings of a full-screen program that has ended meanwhile. The mouse and the like are switched
on only if the program had them on at the end. When bssh leaves, it switches off what is on, as after a lost connection.

If a full-screen program started so long ago that the history does not know its beginning, its drawings land in the scrollback too. What
it paints after the change of size is right.

**`~d`.** The first press says what will happen: how long the session is kept, and which forwarded connections end. The second one does it.
What was typed before goes first; if the program does not read it, bssh says so, and one more `~d` leaves without it. `Ctrl+]` `d` (section
14) is the same with one press, and asks first only if a forwarded connection would end. bssh says what became of the session only when it
knows:

| Answer | bssh says | Status |
| --- | --- | --- |
| The session goes on | That, and the command that brings it back, with the options you used | 0 |
| It has ended | That nothing was left that could go on | 255 |
| None, the connection was lost | That it should go on but is not certain, and the `bssh sessions` command to look | 255 |

### 10.1 On the server itself

In a shell on the server, after a login with any SSH program, the same two commands work **without HOST**: `bssh sessions` and
`bssh attach [SESSION]`. There is no network and no login: the server gives them the rights of the login that the shell belongs to (protocol.md 8.8.8).

- `bssh attach WORD` means a session on the server itself if WORD has at least six digits as in the names that `sessions` shows (`0` to `9`, `a` to `f`), no
  option leads to a server, and WORD is no host in ssh_config. For a host with such a name: `bssh attach -- WORD`.
- ssh_config does not count here. Of the options `-v`, `-q`, `-E`, `-e` and `-o` have a meaning; `-L` is refused.
- The session that the command runs in is "you are here" in the list. Without a name it is never taken, and it does not count as one of several.
- **`~d`** detaches as always. In a session that is shown in another bssh the outer one takes the first `~` at the beginning of a line, so it is `~~d`
  there, and then `~d` as bssh says. `~~.` ends the session that is shown. In the same way `Ctrl+]` twice and then `d` is for the inner one.
- Only that and the end of its program **end the session**. If the terminal goes away, the login ends, somebody ends bssh with a signal, or nobody reads
  its output any more, the session goes on. (Over the network the client ends the session in these cases, as `ssh` does.)
- Without a server, and on Windows and macOS, bssh says so in one sentence that also names the form with a HOST: 255.

How a client does it (`native.Client.local` has the protocol):

1. The path of the socket is in `BSSH_ATTACH`. Without it: `/run/bssh/attach.sock`.
2. Connect, and ask the kernel who is at the other end (`SO_PEERCRED`): root or the own uid, otherwise stop. Send nothing.
3. Read exactly 41 bytes and give them to `native.Client.local`. The first event is that of a login that is through. From there on it is an ordinary
   connection that can only list, attach and detach. It is never resumed.
4. After a **hangup**, or if its terminal is gone, the client detaches or just ends. It must not send `Close(NORMAL)`, which would end the session.

| Answer | What to say | Status |
| --- | --- | --- |
| No socket, or nobody listens | No bssh server with this feature runs on this machine | 255 |
| `NoLogin` | This works only in a login to the bssh server of this machine, and not after `su` or `sudo` or inside `tmux` | 255 |
| `NotAllowed` | This login may not: its key is restricted, or its second factor is too long ago. Log in again | 255 |
| `Busy` | Too many at a time. Try again in a few seconds | 255 |
| State 2 in the list | "you are here": the command runs in this session. Never taken without a name | |
| `SessionAttachFail` 5 | The command runs in that session, or in one that is shown there | 255 |
| `SessionAttachFail` 1 | As above, and also if the login is not good enough any more. Log in again | 255 |

## 11. A key instead of the password

After a login with a password, bssh offers to use a key from then on, once and before the shell begins:

```
You logged in to anna@web1 with a password. A key is safer: nobody can guess it, and it never leaves you. Once the key has
worked, web1 takes no password for anna any more.
Use a key for anna@web1 from now on? (yes/no/never) [no] yes
Passphrase for the new key, or nothing for none:
The new key is in /home/anna/.ssh/id_ed25519_anna@web1.
Trying the key on a connection of its own.
The key works. From now on web1 takes no password for anna any more, only the key in /home/anna/.ssh/id_ed25519_anna@web1.
```

**Answers.** Enter and Ctrl-D mean no, and the shell begins as always. `never` writes `anna@web1` (`anna@[web1]:2222` for another port) to
`no_key_offer`, one account per line: in `$XDG_CONFIG_HOME/bssh` or `~/.config/bssh`, on macOS in `~/Library/Application Support/bssh`.
Take the line out to be asked again. What was typed before the question is not taken as an answer.

**When it does not ask:** with a command, `-N`, `-T`, `-W`, `-s`, `-q` or `BatchMode=yes`; if stdin or stdout is no terminal, or one that belongs to
another program, such as `sshpass`; if a key had a part in the login; if `PubkeyAuthentication=no` or `PreferredAuthentications` rules keys
out; and on a bssh server that does not recommend a key for this login (auth.md A6).

**`bssh key add [option ...] HOST`** does the same at any time, also after a login with a key, and also for an account on the list. It starts no
shell. Status 0: the key works. 1: it does not, or the user said no, and bssh has said why. 255: there was no login, the connection was lost, or there is
nobody to ask.

**Which key.** If there are keys that fit, in files or in the agent, bssh lists them, and `new` makes another one. After a login with a
password Enter takes the first of the list; after one with a key it means `new`, because one of them is there already.

**Into a vault.** If a vault is registered, Enter means `new`, and a new key goes there instead of into a file (section 14).

**A new key in a file** is an Ed25519 key in OpenSSH's format, encrypted if there is a passphrase. Its file is `~/.ssh/id_ed25519_USER@HOST`, with `_PORT` at the
end for another port than 22, and `.2` to `.9` if there is one already: no file is ever written over. Only the user may read it (0600; on Windows the user,
SYSTEM and Administrators). bssh finds these files by their names, for the user, host and port they were made for, and offers them first. `ssh` does
not, and needs `-i` or an `IdentityFile` line.

**The configuration.** Only if the next login would not find the key, because it was named with `-i` or because of `IdentitiesOnly`, bssh shows three
lines and asks whether to add them to the end of `~/.ssh/config`: a comment, `Match originalhost HOST user USER` and `IdentityFile`. Lines that are there are
never changed. With `-F` it only says what is missing.

**How it gets to the server.** On the connection there is, so the password is not needed again. A bssh server has messages for it (auth.md
A6). On other servers bssh adds a line to the account's key file, as vaults.md section 10.4 says. If all administrators of a Windows server share one file, bssh asks
first. If bssh does not know the system, it changes nothing and shows the line and a command.

**The proof** is a second login that offers only this key, to a server with the same host key. If it works, the session goes on over that
connection, and only then does bssh say that the password is closed, if it is. If it does not work, bssh takes the line off the server
again, deletes the new key, also in the vault, says that the password works as before, and goes on with the first connection.

| What happens | What bssh does |
| --- | --- |
| The disk of the server is full | The key file there is as before. The new key is deleted |
| Others may write to the home directory, `.ssh` or the key file, and the key does not work | Names them and asks whether to run `chmod go-w` on them, then tries again |
| The key file has the key already | Nothing is added. If that line has restrictions, bssh shows it and stops |
| The connection is lost before there was an answer | bssh tries the key. If it works, the session goes on. If not, it says that nobody can tell whether the server has the key, and keeps the file |
| The first connection is lost later, and the key does not work | bssh says that the key is still on the server, and keeps the file |
| The disk here is full, or nobody may write to `~/.ssh` | Says so. The server has seen nothing |

## 12. A second factor

A server can want a code besides the password or key: six digits from an app on the phone, or a recovery code. Rules and messages are in auth.md A7 to A13.

**At the login** bssh asks for it, for jump hosts too, and says which host asks:

```
(anna@web1) Verification code:
```

| What happens | What bssh does |
| --- | --- |
| The code is wrong, or was used before | Says so and asks again, up to `NumberOfPasswordPrompts` times for a key. The key's passphrase is not needed again |
| After a password | The server never tells whether the password or the code was wrong. bssh says that, and asks for both again |
| Too many wrong codes with this key | Says that the server takes none for a while, and what the administrator can do: `bssh-server mfa unlock USER` |
| A second factor is required, and none is set up | Asks for the enrolment code, if the administrator has made one (`bssh-server mfa ticket USER`), and otherwise says that one is needed |
| `BatchMode=yes`, or no terminal | Asks nothing: a message and 255 |
| The key is on a security key | "Touch the security key when it blinks". With a PIN the server may want no code (auth.md A11.3) |

What is typed is not shown. Codes, secrets and recovery codes are wiped from memory once they are used, and never written to a log or with `-v`.

**Setting one up.** After an enrolment code at the login, or with `bssh mfa setup`, bssh shows a page with a QR code, the same as an address (`otpauth://`),
and the secret in groups of four for typing. It asks for the first code of the app, and only a right one makes it count. Then it shows ten recovery
codes, once. Enter goes on; the name of a new file writes them there, for the user only (0600), and never over another file. After a login that was only for
this, the shell begins, or the command runs.

- The page is on the terminal's other screen, like that of a full-screen program, so nothing of it stays in the scrollback.
- The QR code needs a terminal with UTF-8 and about 25 rows, or 35 together with the text. If there is no room for both, Enter changes between the two. If there is
  no room for the QR code at all, bssh says so and shows the text.
- bssh draws the QR code itself. The secret goes to no other program and no other computer.
- If the server's answer to the first code is lost, bssh logs in again: that shows whether the new app counts. Then it gets new recovery codes, because the
  first ones were in that answer.

**`bssh mfa status|setup|codes|remove [option ...] HOST`**

| | |
| --- | --- |
| `status` | One line on stdout, such as `anna@web1: set up, 8 recovery codes left`. If the server cannot say it now: a message and status 1 |
| `setup` | Sets one up, or puts another app in the place of the one there is |
| `codes` | Ten new recovery codes. The old ones are worth nothing then |
| `remove` | Takes it away, after a question. Not where the server requires one |

Status 0: done. 1: nothing has changed, and bssh has said why. 255: no login, or the connection was lost. With an ordinary SSH server they say in one sentence
that it cannot do this.

A change needs a code of the last 10 minutes. If the login had none, or it is too old, bssh logs in once more with a code and goes on; `bssh key add` does the same. A
server with `MfaAfter password` asks for a code only after a password. If it takes no passwords from this account any more either, only an enrolment code helps:
`bssh mfa setup`.

**In the middle of a session.** With `MfaMaxAge` a server lets nobody back into a session without another login, once the last one is too old. After a lost connection
bssh then asks for the code on a page of its own, in the same window, and waits with that until nobody types. Afterwards the screen is as it was, with what
the program has written meanwhile. A full-screen program is told to paint itself again. What was typed while there was no connection never reached that session: bssh says so on that
page, and does not send it later. Forwarded connections end, and `-L` takes new ones. Whoever answers with Ctrl-D leaves the session on the server and gets the command that brings it back.

**With ordinary SSH**, also to a bssh server that only speaks that, the server asks everything in words of its own, and bssh shows them without control
characters, each line with the name of the host. There is no QR code then.

## 13. The list of hosts

`bssh` without arguments, with a terminal on stdin and stdout and a `TERM` that is not `dumb`, shows a list of hosts to choose from. Called as
`ssh`, without a terminal or with arguments nothing changes: `bssh user@server` is `ssh user@server`, and does not load the code that paints.

**Where the hosts come from.** Three files, each host once:

| File | What counts | Written by the list |
| --- | --- | --- |
| bssh's `hosts.toml` ([vaults.md](vaults.md) section 9) | every entry | yes: add, change, remove |
| `~/.ssh/config` and what it includes | the names of `Host` lines without `*`, `?` or `!` | never |
| `~/.ssh/known_hosts`, `known_hosts2` | names that are not hashed; `[name]:port`; a name before its address | never |

The system's ssh_config is not searched for names: it seldom has hosts of this user.

**The order.** First the hosts of hosts.toml: those without a group, then each group under its name, as the file has them. Then `+ Add host`,
then the hosts of ssh_config under `From ~/.ssh/config: N`, then those of known_hosts. In each part the host that was chosen last is on top,
and the one that was chosen last of all is the chosen one when the list opens. The times are in `recent_hosts`, next to `native_hosts`, in a
directory that only the user can write to. On the right of a host: `session left`, or when it was last used.

**What it shows.** For the chosen host: user, address, port, the way through jump hosts, the key files that are there, whether an agent is
asked, whether the server spoke bssh's protocol the last time, and the fingerprints in known_hosts. All of it is worked out by the code that
`bssh host` runs, with the same files, and nothing connects anywhere. If `bssh host` would stop with an error, the list says that error.
The first line says how many vaults are registered, and Tab shows them (see **Vaults** below). For a host whose key or password is in one
(section 14) the list names that vault, and so does the form that changes the host: there both are only shown, the key with the key files,
in the order in which bssh tries them. No vault is asked for that. From 90 columns there are three panes, from 64 two, below that the list and a frame with
a few lines about the chosen host, down to a few rows. What is opened (the keys, the form for a host, a question, the sessions) takes the place
of the panes beside the list; the first line names it and the last line has its keys.

**Colours.** Text and ground are the terminal's own. On top there are the few colours of docs/design/tui-options.html: an accent for bssh, the
chosen line and what is open; green for what is good; amber for what waits or is worth a look (a session that was left, a host key that is not
known); red for bad news only; grey for frames and for the words beside keys. A colour never says something alone: a word or a mark says it
too.

| The terminal | What the list uses |
| --- | --- |
| 24 bits (`COLORTERM=truecolor`, Windows Terminal) | the colours as drawn |
| 256 colours | the nearest of them |
| 16 colours | the terminal's own magenta, green, yellow and red; the chosen line inverted; faint text instead of grey |
| `NO_COLOR`, or none | no colour; the chosen line inverted, with its mark |

On a light ground a second set with enough contrast is used. The list asks the terminal for its ground when it opens and does not wait for the
answer: until it comes, or if it never does, `COLORFGBG` counts where it is set, and otherwise a dark ground. `BSSH_THEME=light` or
`BSSH_THEME=dark` says it instead, and then the terminal's answer changes nothing. Other colours, and a ground of their own, come with a
theme (section 16); this look is the one without. Frames have round corners where the terminal is known to
show them (a UTF-8 locale, Windows Terminal), square ones in the older Windows console, and `+ - |` elsewhere.

**Keys.** Typing filters, so the commands are Ctrl keys. Every key in the last line can be clicked, and so can `+ Add host` and the keys in
the panes.

| Key | What it does |
| --- | --- |
| letters | filter by name, address, user, group or tag; every word has to fit |
| Up, Down, PgUp, PgDn, Home, End, the wheel | choose |
| Enter, double click | connect |
| Ctrl+O | connect to a typed `host`, `user@host` or `ssh://user@host:port` |
| Ctrl+G | ask the chosen server for the sessions it keeps (section 10), and go into one |
| Ctrl+K | the remote desktop of the chosen host in a viewer here: `bssh desktop` for it (section 18). The list comes back when the viewer ends, or with Ctrl+C |
| Ctrl+A, Ctrl+E, Ctrl+R | add, change, remove a host in hosts.toml. In the form Tab goes from field to field; `X11` has a few words to choose from, with Left and Right or a click (section 17), and on Windows there is `Clipboard` below it. Everything else that is in the entry stays |
| Tab | the vaults, and back to the hosts |
| Ctrl+Y | the colour themes: Up and Down show each on the list at once, Enter keeps one, Esc goes back (section 16) |
| Ctrl+T | test whether the chosen host answers: the name is looked up and one TCP connection is opened and closed, with its time |
| Ctrl+L | read the files again |
| Ctrl+U, Ctrl+W | empty the search, take its last word away |
| ? | the keys; they scroll where the terminal is small. With those of a session, `Ctrl+]` `p` for the panel beside the shell among them (section 15.1) |
| Esc | empty the search, then quit. Ctrl+Q and Ctrl+C quit at once |

To copy text, select it with Shift held, as in every program that uses the mouse. The list never connects by itself: not to test, and not to
ask for sessions.

**Connecting.** The list leaves the terminal as it found it (the usual screen, no mouse, the cursor, the settings) and starts `bssh` for the
host as a program of its own: options first, then `--`, then the name. What hosts.toml states goes as `-o HostName=`, `-p`, `-l` and `-J`, so it
wins over ssh_config, which fills in the rest. The session is the one of `bssh host`, with its questions and its `~` keys. When it ends, the
list comes back and says what became of it. After status 255 the message of bssh stays on the screen until Enter is pressed. Ctrl-C at a
question of the client ends the client and not the list. If the list is killed, the terminal is put back; only `kill -9` cannot be caught.

**The title of the window** is `bssh` while the list is shown. On every way out of it (a session, a command of `bssh vault`, the sessions
of a host, quitting, a kill that can be caught) the title from before comes back: the terminal puts it aside and takes it out again, as in a
session (section 15), and one that keeps no title has an empty one afterwards, not the list's.

**Sessions that go on.** With a server that speaks bssh's protocol, the list shows the keys for it with the host, one to a line, in two
blocks that stand apart. `In a session there`: `Ctrl+]` `d` leaves a session running, `Ctrl+]` `s` shows how to come back (section 15),
Enter `~` `.` ends a frozen connection, Ctrl+D logs out and ends the session. `Here in the list`: Ctrl+G shows the sessions there. A session
that is started from the list says one line before the shell appears:
`To leave this session running: Ctrl+] d. To see how to come back: Ctrl+] s`. After that the list says with that host that a session was
left, when, and for how long the server keeps it. This is kept in `left_sessions`, next to `recent_hosts`, as what happened here and not as
a fact: Ctrl+G asks the server, and what the server does not name is forgotten. Ctrl+G runs `bssh sessions` for the host and shows its
answer; Enter runs `bssh attach HOST SESSION`, which asks before it takes a session over that another client is in.

The key is Ctrl+G because a key of the list is sometimes pressed a moment late, in the shell of a session: there Ctrl+G rings the bell and
does nothing else. Until 2026-12-30 it was Ctrl+S, which makes a terminal on Linux hold all output until Ctrl+Q, so the session looked dead.
The list still takes Ctrl+S, and names it nowhere. (If a shell stands still after Ctrl+S: Ctrl+Q.)

**Vaults.** Tab, or a click on `Vaults: N` in the first line, shows the vaults that are registered: name and kind, and for the chosen one
the address, the folder, the certificate authority if only one counts, whether its login is in the keychain or typed each time, whether it is
the favourite, and which hosts of the list have their key there and which their password. All of it is what `vaults.toml` and `hosts.toml`
say. Opening the page asks no vault and no keychain, so it says nothing about what is stored in a vault or whether its server answers.
A KeePass file has its path where the others have an address, and `read only` beside it: bssh saves nothing in it, so it is never the
favourite, and `f` says so without starting anything. Without a vault the page says what vaults are good for, how one is added, and that
`bssh vault scan` finds the key files without a passphrase. A `vaults.toml` that cannot be used is named with the reason, as
`bssh vault list` gives it.

| Key on that page | What it does |
| --- | --- |
| Up, Down, the wheel, a click | choose a vault |
| Enter, Ctrl+T | `bssh vault test VAULT`: certificate, login and reading |
| Ctrl+A | `bssh vault add` |
| Ctrl+R | `bssh vault remove VAULT`, which asks before it does |
| f | `bssh vault favourite VAULT`, or `--none` if it is the favourite already |
| Ctrl+G | import keys: `bssh vault scan`, which lists the key files without a passphrase in `~/.ssh` and puts those that you choose into a vault |
| Ctrl+E | the entries of a KeePass file: `bssh vault link VAULT`, which lists those for logins with ssh and uses those that you choose |
| ? | the keys |
| Tab, Esc | back to the hosts |

Each of these leaves the list as a session does and runs that command as a program of its own, on the usual screen, after a line that names
it (`bssh: bssh vault test lab`): it may ask for the login of the vault, and its questions and answers are its own. Then
`bssh: press Enter for the vaults.` waits, so that what it said can be read; only a favourite that was changed comes back at once. The page
reads the files again and says what they say now. What a test found is in no file, so the page keeps it until the list is left:
`Tested  fine, 2 min ago`, or `failed`. After a scan or a link it says how many more hosts of the list have a key or a password in a vault
than before, which is what `hosts.toml` shows of them. Ctrl-C at a question ends that program and not the list. Add, test and remove have
the keys that they have for a host; Ctrl+G and Ctrl+E are two of the keys that do no harm in a shell (below). No other letter does anything
there, so text that is pasted by mistake starts no program.

The list tells its client where to say these things in the variable `BSSH_LIST_NOTE`, a file in bssh's own cache directory. Nothing else
reads it.

**On Windows.** The list is the same in Windows Terminal. In another console it has square corners and 16 colours, unless `COLORTERM`
or `TERM` say more. If the colour scheme is a light one and the list does not see that by itself, `BSSH_THEME=light` says it. The session
runs in the same window, as a `bssh.exe` of its own that the list starts from where it was started itself, also as `.\bssh`. Ctrl-C at a
question of that client ends the client, and the list comes back; Ctrl-Break and a closed window end both. After a client that was killed
the list puts the console back as it was. If the list itself is killed, nothing can: the window keeps the list's screen, and a new tab is the
way out. The list gives the window no title there: the console of Windows passes a title on to the terminal only when it paints
next, and never the one that it began with, so the title of before cannot be given back through the console. hosts.toml and the list's own files (section 9) are written into directories that only the user, the system and the administrators
can write to, and take their rights from there; a hosts.toml that somebody else can write to is not used.

**The keys of the list in a shell.** A key that is pressed a moment late, or by habit, lands in the shell of a session. None of the list's
keys stops a shell there, and a test presses each of them in bash and sees the next command run:

| Key | In bash | In an editor or a pager (from their manuals, not tried) |
| --- | --- | --- |
| Ctrl+G | rings the bell | vim and less show the file's name, nano its help |
| Ctrl+Q | nothing; it also lets output go on that Ctrl+S has stopped. Where the terminal does not stop at Ctrl+S (bssh.exe, `stty -ixon`): the next key is taken as it is | vim begins a block |
| Ctrl+R | begins a search in the lines of before, which shows; Ctrl+G or Esc leaves it | vim does again what was undone |
| Ctrl+T | swaps the last two signs of the line | |
| Ctrl+W, Ctrl+U | take the last word, or the whole line, away that was typed and not sent | vim waits for a window key, or scrolls |
| Ctrl+E, Ctrl+A | move to the end or the start of the line | vim scrolls a line; Ctrl+A adds one to the number under the cursor |
| Ctrl+O | runs the line that is typed, like Enter | nano asks for a name to write to. On macOS and the BSDs a program that reads lines loses its output until Ctrl+O again; Linux has no such key |
| Ctrl+L | clears the screen; the lines of before stay in the terminal | they paint again |
| Tab | completes the word, or does nothing in an empty line; twice, it offers to list every command, and `n` declines | an editor writes a tab; vim jumps forward in its list of places |
| Up, Down, Enter | the line of before, and Enter runs it | |

Enter is the one that no choice of key can make harmless: in the list it connects, in a shell it runs what is typed, or with Up the command
of before. The window's title says where one is (section 15).

**Not there yet.** From the page of the vaults: saving a single secret and a new key, which are `bssh vault save` and `bssh vault keygen`
(section 14), and a scan of another directory than `~/.ssh`. What only a vault's server knows is not on the page: how much is stored there,
and whether the login may save.

## 14. Vaults

A vault keeps keys, passwords and API keys, so that nobody has to keep them in files. bssh knows **Infisical**, **Vaultwarden**, **Keeper** (its Secrets Manager) and **KeePass** files (KDBX 4). It only
reads KeePass files and never changes one. **With Keeper it was tried only against a server of our own so far, never against the real service** (vaults.md 2.9). How it talks to them, what it checks and what each of them can see is in [vaults.md](vaults.md), with the screens in its section 7.9.

| Command | What it does |
| --- | --- |
| `bssh vault add` | registers one: asks for the kind, a name, the address and the login, tries the login and reading, and only then writes it to `vaults.toml` |
| `bssh vault list`, `test [VAULT]` | shows them; tries certificate, login and reading |
| `bssh vault favourite VAULT`, `--none` | the one that is offered first |
| `bssh vault remove VAULT` | forgets it, and its login in the keychain. What is in the vault stays there. For a name that is not registered it deletes what an `add` without an end has left in the keychain |
| `bssh vault save key FILE` | puts a key file into a vault, and asks then whether to delete the file. Enter means no |
| `bssh vault save password [NAME]`, `save api [NAME]` | asks for the secret without showing it, or reads it from another program with `--stdin` |
| `bssh vault keygen [NAME]` | makes a new key in a vault and prints its public half |
| `bssh vault scan [DIRECTORY]` | lists the private keys without a passphrase in `~/.ssh` or that directory, and puts those into a vault that you choose |
| `bssh vault link VAULT` | lists the entries of a KeePass file that are for logins with ssh, and uses those that you choose from then on |

`--to VAULT` chooses the vault, and `--target user@host[:port]` says what it is for: what is saved carries the user and the host. A secret is never
an argument. Everything that is saved is read back and compared before bssh says that it is there.

In the list of hosts, Tab shows the registered vaults, and test, add, favourite, remove, scan and link can be started from there (section 13).

**A key file is deleted** only after its key came back from the vault as it was, only after a typed `yes` for exactly this file, and never without a terminal. Deleting does not make sure that
the key is gone: an SSD, snapshots, a cloud folder or a backup may keep copies. bssh says that before it asks, and also if `ssh`, `scp` or `git` use the file.

**In a KeePass entry** the field URL says for which login it is: `ssh://anna@web1` or `ssh://anna@web1:2222`, or `ssh://web1` with the user name beside it. The password is in its own field.
A key is an attachment, and its passphrase is the password of the entry, as KeeAgent and KeePassXC have it. More addresses go into the fields `KP2A_URL`, `KP2A_URL_1` and so on.
The file has to open with a password alone. If its settings ask for more than 512 MiB of memory or some ten seconds of work for each try of the password, bssh says so and asks
first, for whoever wrote the file has chosen them. Ctrl+C stops the work.

**The login of a vault** is kept in the system's keychain if there is one and the user wants that, otherwise it is typed each time.

**Keeper** needs the program `bssh-ksm` beside `bssh`. It is in the packages, or `ksm/build.sh out/bssh-ksm` makes it (that needs Rust). bssh starts only the one beside itself, no link to one and none that others could change, and without it everything else works.
In Keeper you need an application in the Secrets Manager, a shared folder that is shared with it with "Can Edit", and the one-time token of a new device. `bssh vault add` asks for the token and makes a configuration out of
it, which is the login from then on. A token is good once and not for long, so:

| What happens | What bssh does |
| --- | --- |
| There is a keychain, and you want it there | The configuration goes into the keychain and is read back before anything else is tried. If the rest fails, `bssh vault add` with the same name goes on with it, and `bssh vault remove` with that name deletes it |
| No keychain, or you do not want that | Says before it uses the token that it will show the configuration once, for you to keep, and that you have to paste it at each login. `no` leaves the token unused |
| You have a configuration in base64 already | Takes that in place of a token |
| Keeper refuses the device later | Says so. Somebody has removed it, or "Lock external WAN IP Address" was on when it was made, and this computer has another address now. That needs a new device without the lock |
| The folder is shared only for reading | Says so when a folder is chosen, in `bssh vault test`, and when something is to be saved |

bssh talks only to Keeper's own hosts, and not through a proxy yet. A key file with a passphrase keeps it, and bssh asks for the passphrase at each login.

**A new key goes into a vault.** Once one is registered, the question after a login with a password (section 11) goes on like this:

```
Use a key for anna@web1 from now on? (yes/no/never) [no] yes
Where should it be kept?
  1  the vault "lab" (Infisical, infisical.example.lan)
  2  the vault "home" (Vaultwarden, vw.example.lan), your favourite
  3  a file in ~/.ssh
The number, or the name of a vault [home]:
API client_secret of the vault "home":
master password of the vault "home":
The new key is in the vault "home", and came back from there as it was.
Trying the key on a connection of its own.
The key works. From now on web1 takes no password for anna any more, only the key in the vault "home". Take good care of it: without it only the administrator of
web1 can let you in.
```

This key is never on the disk. It has no passphrase, because the vault encrypts it. bssh notes in `hosts.toml` where it is, for this user, host and
port, and takes it from there at the next login. For other logins no vault is asked.

| What happens | What bssh does |
| --- | --- |
| The vault cannot be reached at a login, or does not have the key any more | Says so, and goes on with the other keys and the password |
| The vault does not take the new key, or gives back another one | Says so and asks again where to keep it. The server has heard nothing of the key yet |
| The server does not take the key, or the key does not work | Takes it out of the vault again; in Vaultwarden it is in the trash then. What `hosts.toml` said before counts again |
| Nobody can tell whether the server has the key | The key stays in the vault, and bssh says so |
| The login of the vault has to be typed, and nobody can be asked (`BatchMode`, a script) | Says so, and goes on without this key |

**A password goes into a vault, too.** If you say no to the key, or the server takes none, bssh asks once more before the shell begins:

```
bssh can keep the password for anna@web1 in the vault "lab", and send it the next time by itself.
Save it? (yes/no/never) [no] yes
client secret of the vault "lab":
The password is in the vault "lab", and came back from there as it was. bssh sends it only to anna@web1:22, and only if the server has the host key SHA256:7Yb...
```

`never` writes the account to `no_password_offer`, a file like `no_key_offer` (section 11). The question comes only if a vault is registered that bssh can write to.

bssh sends a saved password only to the user, address and port it was saved for, only if the item in the vault says the same, and only to a server with a host key that belongs to it.
If the server has another key now, or the password was saved by hand and never used, bssh shows the fingerprints and asks:

```
The server has another host key than when the password for anna@web1 was saved.
Then: SHA256:7Yb...
Host key now: SHA256:q0D...
Send the saved password to this server? (yes/no):
```

It is sent once. If it is wrong, bssh says so, asks for the right one, and offers to save that in its place. With `BatchMode=yes`, or where
there is no terminal (a service, cron), it is not sent: only keys work there.
A private key is never saved or sent as a password. If a login in Vaultwarden was made with an old client and its address does not count, bssh says so: open the item in a Bitwarden client
of today and save it there, or use `bssh vault save password`.
Once a key works for the login, bssh asks whether to take the password out of the vault. If it stays, it is a way back in, and bssh asks each time before it sends it.

**With a second factor** (section 12) the vault is asked once per login, not again for the code.

## 15. In a session: the title, Ctrl+], its two pages and the panel

`bssh user@server` at a terminal is `ssh user@server`: the shell there has the whole window, and what it writes goes to the terminal as it
is. bssh has no terminal of its own in between. So copying, pasting, the mouse, the wheel, scrolling back and programs that take the whole
screen work as with `ssh`, and as the terminal does them. On top of that bssh has four things of its own. The fourth, the panel beside
the shell, is the only one that changes this, and only for who asks for it (15.1).

**The title of the window** says where it is: `server - bssh (Ctrl+] ? for keys)`, with the name as you typed it. While the server does
not answer it is `server: no answer - bssh`. At the end the title from before comes back where the terminal keeps one, and an empty one
where it does not.

A program on the server can name the window itself, and the `.bashrc` of Debian and Ubuntu does so at every prompt
(`user@host: ~`). Its title stays, and bssh sets it once more with its words behind it: `user@host: ~ - bssh (Ctrl+] ? for keys)`. So the
key is in the title for as long as the session lasts, behind what the shell or an editor says there, where a long title is cut first.
What the program wrote goes to the terminal as it wrote it; bssh's title follows as a sequence of its own, after everything the program
wrote at once, and never in the middle of another sequence. Nothing is added to a title that has bssh's words already (a bssh inside this
session), to one of more than 254 bytes, and with `-e none` or `-e ^]`, where the words would be wrong. A program that reads the title back
from the terminal gets it with these words; few terminals answer that question at all.

**A line only when something happens**, in the top row: that the server does not answer and for how long (section 8), and for four seconds
that it answers again. After `Ctrl+]` `d` bssh says that the session goes on, and the command that leads back to it.

**`Ctrl+]`, then a key**, anywhere in a line:

| Keys | What they do |
| --- | --- |
| `Ctrl+]` `d` | leave the session running (section 10). At once; bssh asks first only if a forwarded connection would end with it, or a graphical program lose its window |
| `Ctrl+]` `s` | the page about the session |
| `Ctrl+]` `p` | the link in a panel beside the shell, and away again (15.1). It stays as you left it, in later sessions too |
| `Ctrl+]` `PgUp` or `Up` | with the panel open: a page back in what scrolled away (15.1). Without the panel both keys go to the program |
| `Ctrl+]` `t` | the colour themes, in the panel where it stands and on a page otherwise (section 16) |
| `Ctrl+]` `r` | the remote desktop of the host in a viewer on this computer, if it has one (section 18) |
| `Ctrl+]` `?` | the page with the keys. `Ctrl+]` alone shows it after 0.7 seconds |
| `Ctrl+]` `Ctrl+]` | one `Ctrl+]` for the program on the server |
| `Ctrl+]` and any other key | both go to the program, which they were meant for then |

The `~` keys work as before. Where no session outlives its connection (an ordinary SSH server, or a bssh server that keeps none), `Ctrl+]`
`d` says so and how to end the session instead.

**The two pages** take the terminal's other screen, so nothing of the shell is lost: after Esc it is there as it was, with its scrollback.
While a page is open, the output of the server waits; nothing is dropped. A program that has the other screen itself (an editor, `less`)
gives its place and paints again afterwards. On a page `d`, `s`, `t`, `r` and `?` work without `Ctrl+]`; Esc, `q`, Enter and Space close it; other
keys and the mouse do nothing, and nothing typed there reaches the server.

```
 ● bssh  server                                                                           Connected
╭─ Session ────────────────────────────────────────────────────────────╮ ╭─ Link ──────────────────╮
│ Leave it running  Ctrl+] d, or Enter ~ d                             │ │ ● Connected             │
│ Come back         bssh attach server 3fa9c2                          │ │                         │
│ See what runs     bssh sessions server                               │ │ Latency    38 ms        │
│ Kept for          24 hours without bssh, also if the connection is   │ │ Jitter     2 ms         │
│                   lost: bssh connects again by itself.               │ │ Protocol   bssh         │
│                                                                      │ │ Here for   14 min 22 s  │
│ Host              me@server.example port 22                          │ │ Shown      142 kB       │
│ Second factor     set up, 8 recovery codes left                      │ │ Typed      38 bytes     │
│ Sessions there    this one and 2 more                                │ │                         │
│ Beside the shell  Ctrl+] p shows the link there, and hides it        │ │ If the link drops       │
│                                                                      │ │ shell kept for 24 hours │
╰──────────────────────────────────────────────────────────────────────╯ ╰─────────────────────────╯
 d Leave it running   ? Keys   t Themes   Esc Back
```

Every value is one that bssh has: the names and the port it connected to, the jump hosts (a line `via user@host` for each, in the frame
about the link), the protocol, the time and the bytes since this
bssh came into the session, and what the server answers when the page asks it about the second factor (section 12) and the sessions of the
account. If the key that the server took at this login came out of a vault (section 14), a line `Key` says `from the vault` and its name;
for a key from a file or the agent, and for a password, there is no such line. With graphical programs (section 17) a line `X11` says `untrusted` or
`trusted`, and below it `Programs` how many connections of such programs there are; the panel has both too. If you asked for them and there is no display, the line says `off`: first
in the frame about the link, so that the smallest panel has it too, and on the page about the session with the reason in a sentence, also where bssh said nothing at the start because only a line in a file had asked. What is not known is not shown: no line about the second
factor from a server that does not say, and no time of an answer before one was taken. Both pages begin with how to leave the session running and how to come back, with the name
of this session. Where the session cannot be left running, the page says why, and both it and the frame about the link say what happens
when the network drops: `shell kept for 24 hours` on a bssh server; `the way through user@jump comes back by itself, for up to 24 hours`
where an ordinary server is reached through a bssh jump host (section 6, the second row of its table: the connection to the jump host
comes back and the ordinary server sees a pause); `the session ends` for an ordinary server that is reached directly or through
ordinary ones. The frame about the link stands beside the other one from 90 columns and 14 rows on; below that its lines are in the one
frame, and a window that is too small for everything loses the lines that are only good to know first.

**Latency** is how long the last answer of the server took, from when bssh handed its question to the system until it had the answer: the
way there and back, and what the server and bssh needed themselves. While nobody looks, bssh sends nothing to measure it, and takes the
time of answers to what goes out anyway. While the panel or one of the pages shows the time, an ordinary server is asked every five
seconds, because one time from the start of the session says nothing about now, and in a panel that is always there it looks broken:

| The server speaks | What is timed | How often |
| --- | --- | --- |
| bssh's protocol | the acknowledgement of what is typed, and of the ping that bssh sends after 15 seconds of silence (protocol.md 7.3) | with every answer, so the time is at most some seconds old |
| ordinary SSH | the answer to the opening of the session | once, at the start |
| ordinary SSH, while the panel or a page is open | that, and the answer to a question of bssh's own (`keepalive@openssh.com`, the one of `ServerAliveInterval`: about 100 bytes there and back) | every 5 seconds |
| ordinary SSH with `ServerAliveInterval` | that, and the answer to each of its questions | at that interval, while the server is quiet |

Without the panel and the pages a session with an ordinary server sends not a byte more than before, and what `ssh` sends.
Through jump hosts, `Latency` is the time of the target, through the whole way. A line **First hop** below it has the time of the first
server on the way, which is the part that the network of this computer decides: measured in that connection as the table says, and
asked every five seconds too if that server speaks ordinary SSH.

An ordinary server says nothing by itself, so that question is also how the panel and the pages know that it still answers. When
its answer is three seconds late and nothing else has come from the server meanwhile, the first line says `No answer` and for how
long, in amber, and no time of before; a server that is busy sending is not called silent. With the answer it is `Connected` again.

**What the question costs.** A session with an ordinary server in which nothing is sent outlives any pause of the network, because
neither side notices it. A question that is under way does not: the system tries to deliver it, and gives the connection up when
that fails for too long (on Linux after about 15 minutes by default, on Windows in well under a minute). That is so for every key
typed during the pause and for `ServerAliveInterval` too, and with the panel open it is so every five seconds. Whoever needs an idle
session with an ordinary server to outlive long pauses closes the panel there (`panel = false` for that host), or reaches it
through a bssh server, which brings its connection back by itself (section 6). bssh does not hold the question back while the line
is idle: then the panel would say `Connected` on a way that it has not heard from, which is what it is there to prevent.

The clock counts whole milliseconds, so a faster answer is `under 1 ms`. An answer that is a minute old or more stands with its age
(`38 ms, 14 min ago`): after a page was closed and no panel is open, with ordinary SSH and without `ServerAliveInterval`.
**Jitter** is by how much one answer differed from the one before it, on average over the last eight at most. It is there from four
answers on, and not for an old one. While the server does not answer, neither line is there: the head says for how long it has been
silent. The time has no colour of its own; whether it is good for the work is for the reader to say. In the list, Ctrl+T shows the time of
the one TCP connection that this test opens (section 13), as `Latency` too; that is a test on request and not a session, and one time says
nothing about jitter.

The colours are those of the list (section 13), with the same rules: `NO_COLOR`, 16 or 256 colours, `BSSH_THEME=light`, and frames of
`+ - |` where the locale is not UTF-8. With a theme (section 16) the pages and the panel have its colours and its ground; the shell never has.

**None of this** when bssh is called as `ssh` or with `--as-ssh`, when stdin, stdout or stderr is not the terminal (a pipe, a file, a
script, also with `-tt`), with `TERM=dumb`, or in a session without a terminal. Then not a byte goes to the terminal that `ssh` would not
write. With `-e none` the title and the lines stay, and every key goes to the server. With `-e ^]` the key is the escape key after Enter,
as you said, and not bssh's.

**Other keyboards than the American one, on Windows.** Windows gives Ctrl with the key of the `]` whatever the American keyboard has in
that place: on a Brazilian ABNT2 keyboard that is `Ctrl+\`, which ends a program on the server, and on many others it is nothing at all.
So bssh.exe looks at the key itself: Ctrl with the key that has the `]` is `Ctrl+]`, also where the `]` needs AltGr. Then AltGr is not
pressed with it:

| Keyboard | `Ctrl+]` on Windows |
|---|---|
| American, British, Brazilian ABNT and ABNT2 | `Ctrl` and the key of the `]` |
| German, Portuguese, Danish, Norwegian, Swedish, Finnish, Turkish | `Ctrl+9`, where AltGr makes the `]` (German also `Ctrl` and the key of the `+`) |
| French | `Ctrl` and the key of the `)` |
| Spanish, Italian, Belgian, Swiss, Canadian French | `Ctrl` and the key that has the `]` with AltGr |
| Czech, Hungarian, Slovak, Croatian and Slovenian, where `]` is AltGr with the G | `Ctrl` and the key of the `)`, `ú`, `ä`, `č`; `Ctrl+G` stays what it is |
| Dutch, where Windows makes Esc of that key | `Ctrl+5` |
| those without a `]`, as the Russian one | `Ctrl` and the key in the American place of the `]` |

**`Ctrl+5` does it on every keyboard on Windows**, and the page with the keys names it. `Ctrl` with the key of the `\` still goes to the
program. `Ctrl+AltGr+9` types a `]` on Windows, because AltGr alone is Ctrl and Alt there. On a Brazilian keyboard the console says which
of the two keys it was only when the key comes up, so bssh.exe waits for that, for a second at most; a key that is held longer than that
is taken for `Ctrl+]`. A terminal that sends bytes and not keys to the console (Windows Terminal sends keys) has the same byte for both,
and there both are `Ctrl+]`.

**On Linux** nothing of this is needed. The terminal makes the byte from the character of the key and not from its place, so on an ABNT2
keyboard the key of the `]` gives `Ctrl+]` and the key of the `\` gives `Ctrl+\`. Where `]` needs AltGr, `Ctrl+AltGr` with that key is
`Ctrl+]`. `Ctrl+5` is the same key since the VT220, in xterm and the terminals that follow it; not on a French or a Czech keyboard, whose
5 needs Shift. Checked with libxkbcommon, which says the byte for a key of a layout (American, Brazilian, German, Portuguese, Spanish,
Latin American, French, Italian, Czech, Russian). Not checked: xterm, GNOME Terminal and other windows themselves, which may have
shortcuts of their own.

**If the output stands still after Ctrl+S**, Ctrl+Q lets it go on: the terminal on the server holds it, as with `ssh`. bssh does not say
that this has happened, because it cannot know: whether that terminal stops at Ctrl+S is set there and changes with the program (an
editor takes the key for itself), and an ordinary SSH server tells the client nothing about it. The page with the keys names Ctrl+Q for
it. bssh.exe asks for a terminal that never stops (section 9).

What a terminal sends for `Ctrl+]` when a program asked it for more than a byte is understood too (`CSI 93 ; 5 u` of kitty's keyboard
protocol, also with Caps Lock or Num Lock, and `CSI 27 ; 5 ; 93 ~` of xterm; with 53 in place of 93 for `Ctrl+5`). Between the marks of a paste (`CSI 200 ~` and `CSI 201 ~`)
no byte is a key. A program that asks the terminal to send *every* key as a sequence gets `d`, `s` and `?` after `Ctrl+]` itself.

**Not there yet.** A line that is always there (the drawing has one at the bottom). Files, ports and vaults from the menu of the drawing do
not exist yet.

### 15.1 The panel beside the shell

`Ctrl+]` `p` puts the frame about the link at the right of the shell, and takes it away again. The shell stays in use beside it. The
panel is for a window that stays open through a working day: the state of the link, the time of its answers and what to type to leave
and to come back are in view without a key.

```
$ systemctl is-active nginx                                         ╭─ Link ────────────────────╮
active                                                              │ ● Connected               │
$ tail -n 2 /var/log/syslog                                         │ me@server.example port 22 │
00:22:01 cron[642]: (root) CMD (cleanup)                            │ via me@jump.example       │
00:24:02 bssh-server: session opened                                │                           │
$ █                                                                 │ Latency    38 ms          │
                                                                    │ Jitter     2 ms           │
                                                                    │ First hop  12 ms          │
                                                                    │ Protocol   bssh           │
                                                                    │ Here for   14 min         │
                                                                    │ Shown      142 kB         │
                                                                    │ Typed      38 bytes       │
                                                                    │                           │
                                                                    │ If the link drops         │
                                                                    │ shell kept for 24 hours   │
                                                                    │                           │
                                                                    │ Ctrl+] then               │
                                                                    │ d     leave it running    │
                                                                    │ p     hide this panel     │
                                                                    │ s ?   more, and all keys  │
                                                                    │ PgUp  scroll back         │
                                                                    │ Drag selects and copies   │
                                                                    │                           │
                                                                    │ Come back with            │
                                                                    │ bssh attach server 3fa9c2 │
                                                                    ╰───────────────────────────╯
```

The panel has the lines of the frame on the page, and the same rules: only values that bssh has, the account and the way first, a `Key`
line for a key from a vault, no time while the server is silent (the first line says `No answer` and for how long, in amber). Below them
it says what to type; a window with few rows loses the hints first, then the lines that are only good to know. It is 30 columns wide,
with the free column before it. It is painted again only when one of its lines says something else: the time counts seconds in the first
minute and while the server is silent, and minutes after that. Nothing that the server writes can stay there or change a value: the
shell's part ends before the panel, and bssh paints the panel. One thing can reach into it for the moment of one frame: a cell with
many signs in the shell's last columns (letters with marks, emoji sequences) in a terminal that draws them side by side and not as
one. bssh writes no more signs of such a cell than stay in that row of the terminal, and paints the panel's line anew behind every
row that has one, in the same frame. Signs that turn the direction of writing (U+202E and its kind) are not passed on.

**Off unless you want it.** In this order, the first that says something counts:

| Where | What |
| --- | --- |
| `bssh --panel ...`, `bssh --no-panel ...` | for this call. bssh's own, so it stands in front of everything else: `bssh --panel -p 2222 server`. Not with `--as-ssh` or as `ssh` |
| `panel = true` or `false` in the entry of the host in `hosts.toml` | for that host: the entry with the name that was called, or else the first one with its address and port |
| `panel = true` or `false` in `hosts.toml` in front of the first entry | for all hosts |
| what you did last with `Ctrl+]` `p` | whoever opened it has it in the next session, on every host, until the same key closes it |
| | off |

The last choice is one word, `open` or `closed`, in the file `panel` beside bssh's other notes of its own: `~/.cache/bssh/panel` (or
under `$XDG_CACHE_HOME`), on Windows `%LOCALAPPDATA%\bssh\panel`. Only `Ctrl+]` `p` writes it, for the user alone; nothing else is in
it, and removing it is the same as `closed`. `hosts.toml` is read as everywhere: only the user's own file that nobody else can write
to. The list of hosts keeps both lines when it writes the file anew, and has no field for them yet.

**The window's width.** While the panel stands, the server is told the width that is left, so programs there break their lines at the
shell's edge and full-screen programs fit; when it goes, the whole width, and such a program paints itself again. With the panel wanted
from the start the server never hears another size than the shell's. The panel needs a window of 90 columns and 8 rows. In a smaller
one `Ctrl+]` `p` says so and names `Ctrl+]` `s`, which shows the same on a page; the panel comes by itself when the window grows to
that size, and goes while it is smaller.

**How it is done, and what that means.** Without the panel nothing changes: bssh has no terminal of its own, and what the server
writes goes to yours as it is, byte for byte. With the panel a terminal of the shell's width inside bssh reads what the server writes,
and your terminal shows bssh's picture of it on its other screen (the one that editors use), with the panel beside it. So while the
panel is open, scrolling back, selecting and copying are done by bssh, and they work like this:

| | With the panel open |
| --- | --- |
| Scrolling back | The wheel, three rows a step. `Ctrl+]` `PgUp` (or `Ctrl+]` `Up`) goes a page back; from then on PgUp, PgDn, the arrows, Home and End move, Esc or `q` returns to the newest lines, and any other key returns and is typed. (Esc and `q` only as a key by itself: text that begins with one, and whatever the terminal marks as pasted, is typed whole.) The panel says by how many rows the shell is scrolled back. New output does not move what you are reading. |
| Selecting | Drag with the left button: only the shell's part is selected, never the panel's text, and whole lines of a long command come without the break at the shell's edge. A double click takes a word, also one that the end of a row has broken, a triple click a row. Dragging past the first or last row scrolls. |
| Copying | On release, what was selected is copied: on Linux and macOS through the terminal (`OSC 52`), in bssh.exe into the Windows clipboard directly. Spaces at the end of a row are not copied. At most 1 MiB: a larger selection is not copied, and bssh says so in the shell. |
| Pasting | As always, by the terminal's keys (Ctrl+Shift+V, Shift+Insert, Ctrl+V in Windows Terminal), with its marks around it where the program asked for them (bracketed paste). The mouse is bssh's meanwhile: bssh.exe pastes the Windows clipboard at a click of the right button, as the console does; the middle button of X11 pastes with Shift held. |
| Programs that use the mouse | get it, as without the panel, with the same coordinates: the shell is on the left. In such a program the wheel and a drag are the program's (in `vim` with `mouse=a`, `htop`, `tmux` with the mouse on); a button that went down in the shell and comes up over the panel comes up for the program at the shell's last column. In a full-screen program that did not ask for the mouse, the wheel sends three arrow keys up or down, which is what terminals do there (`less`, `man`). |
| The terminal's own selection | With Shift held, the mouse is your terminal's, as in every program that uses the mouse. It selects what the window shows, which includes the panel's column. |
| After the panel is closed | The lines that scrolled away meanwhile are in your terminal's own scrollback, each once, long lines in one piece, and the screen is as the program left it. |
| The end of the session, `Ctrl+]` `d`, a kill, a crash | The terminal is back on its usual screen with its mouse, its cursor and its settings, and has the lines of the session. |

**What does not work with the panel open**, and works again as soon as it is closed:

- Your terminal's own scrollback, search and selection do not reach into the session while the panel stands: its other screen has no
  history. What scrolled away is in bssh (up to 8 MiB of it, then the oldest lines go: about 11,000 rows in a window of 123 columns,
  6,000 in one of 200), and all that is kept is given to the terminal when the panel closes or the session ends. After `kill -9` of bssh, or when the computer goes down, the terminal is left on the other screen with the mouse switched on
  (`reset` puts it right) and those lines are lost, as with any program that is killed on that screen.
- Copying needs a terminal that lets programs set the clipboard (`OSC 52`): Windows Terminal, kitty, WezTerm, foot, iTerm2, Alacritty,
  xterm with `allowWindowOps`, tmux with `set-clipboard on`. GNOME Terminal and Konsole do not; there select with Shift, or close the
  panel for it. bssh cannot know whether the terminal took the copy. bssh.exe does not depend on this.
- Rows that stood above the cursor when the panel came, and that a program then wrote over, are in the scrollback twice after it is
  closed: once as they were and once as they are. Without that, they would be missing.
- Pictures (sixel, kitty, iTerm2), links (`OSC 8`) and the marks of a shell for its prompts (`OSC 133`, `OSC 3008`) are not passed
  on: cells have signs and colours only. A link is plain text meanwhile. The title of the window, the colours of the terminal, the
  bell, the shape of the cursor, what the program asks of the keyboard, the working directory (`OSC 7`) and notifications (`OSC 9`,
  `99`, `777`) are passed on.
- Signs that the terminal and bssh measure differently in width (rare emoji sequences) can stand a column off until the row is painted
  again.
- What bssh itself says in the session (`-v`, that a connection is lost and back) stands in the shell's part like output, on lines of
  its own; a question (a password for a jump host, a code) takes the whole window, and the picture comes back after it.
- What bssh said before the session began is there too, as the first lines of the shell's part, broken at its width, and one scrolls
  back to them like to any other line: a warning about a file, why X11 or compression is off, that bssh is a newer one now. Not among
  them are the lines of `-v` and what stood before a question that you answered (a password, a new host key). Those stand in the
  terminal above the picture, where everything is once the panel goes. With `-E` all of it is in that file, and none of it at the
  terminal.
- A server's question to the terminal gets the answer it would get without bssh, in the order of the questions. The real terminal
  answers what it is and can do (its kind, its colours, the keyboard, where bssh has passed the program's setting on first); bssh
  answers what only its own terminal knows while the panel stands: the size, the place of the cursor, the pen, the margins, the
  modes of the screen. So that an answer of bssh's does not overtake one of the terminal's, bssh puts a question of its own behind
  each one that it passes on (`CSI 5n`, which every terminal answers) and holds its later answers until the answer to that has
  come. A terminal that does not answer it delays them by a second, and no longer. To a program that asks without end and reads
  nothing, no more than 8 KiB of answers wait. `OSC 52` from the server is treated as without the panel: it goes to the terminal,
  which decides.
- An order that the server has begun and not ended when the panel is opened is waited for, for 0.3 s; after that the terminal is
  told to drop its start, and its end is read by bssh only (a title or a copy to the clipboard that was cut in two there is lost).
  When the panel is closed in the middle of one, the terminal gets its start then and reads the end itself.
- Of kitty's keyboard protocol the terminal has the flags that the program has in force, on both of its screens, also after the panel
  is closed. Flags that a program put aside while the panel stood (its stack) are not put aside in the terminal.
- A line so long that it began above the first row of the window when the panel came is in two pieces afterwards: bssh knows only
  the rows that the window showed. When the window gets another size while the cursor's row has a coloured ground to its end, that row loses the colour behind its
  last sign.

**Speed.** With the panel, what the server writes is read by bssh's terminal first, and the picture is painted at most every 16 ms,
however much comes. A `cat` of 21 MB took 2.4 s without the panel and 2.0 s with it on the computer where this was measured (the
picture skips what nobody could read); while nothing happens the panel costs a repaint of one line a second in the first minute and
one a minute after that, and no processor time between them.

**What bssh keeps in memory for it.** Until the panel is opened for the first time in a session, bssh's terminal does not exist;
bssh only keeps the last of what the server wrote, to begin the picture with: at least 512 KiB of it and at most 1 MiB. From the
first opening on, that terminal stays until the session ends, also while the panel is closed, with its history of up to 8 MiB; where
this was measured bssh had 22 MB without it and 30 to 32 MB with it. Both hold what programs showed, like the scrollback of your
terminal, and that can be a secret that a program printed. When the session ends bssh overwrites them, as far as it still has them:
not what went back to the system before, with the oldest lines or after a new size of the window. bssh writes no core dumps.

## 16. Themes

A theme is a set of colours for what bssh shows of its own: the list of hosts with its pages and questions (section 13), and in a
session the two pages and the panel beside the shell (section 15). The shell of a session, and everything a program on the server
writes, is never painted with a theme: that is the terminal's, with the terminal's colours.

All of them, in the list and in a session with the panel: [design/themes/overview.png](design/themes/overview.png). Each one larger,
with its side for a light terminal: `docs/design/themes/`.

| Name | Sides | What it is |
| --- | --- | --- |
| `default` | dark, light | the look that bssh came with (section 13). Text and ground are the terminal's own |
| `catppuccin` | Mocha, Latte | [Catppuccin](https://github.com/catppuccin/palette) |
| `dracula` | dark | [Dracula](https://draculatheme.com/spec) |
| `nord` | dark | [Nord](https://www.nordtheme.com) |
| `gruvbox` | dark, light | [Gruvbox](https://github.com/morhetz/gruvbox) |
| `solarized` | dark, light | [Solarized](https://ethanschoonover.com/solarized/) |
| `tokyo-night` | Night, Light | [Tokyo Night](https://github.com/tokyo-night/tokyo-night-vscode-theme) |
| `high-contrast` | dark, light | bssh's own: black and white, and every text at least 7 to 1 on its ground |
| `none` | | no colour at all: bold, faint and inverted only, as with `NO_COLOR` |
| `own` | as the file says | your own colours, where there is a `theme.toml` (below) |

**Choosing one.**

- In the list: Ctrl+Y opens the themes beside the list. Up, Down, Home, End, the wheel and a click move the choice, and the whole
  list is painted with that theme at once. Enter keeps it. Esc, or Ctrl+Y again, goes back to the one from before. The key stands in
  the first line (`^Y Theme`, from 72 columns on) and in the help (`?`).
- In a session: `Ctrl+]` `t`. Where the panel stands, the themes are offered in it and it is painted with each one at once, beside
  the shell, which stays as it is. Without the panel they have a page of their own, as the other two; `t` on those pages leads there
  too. Up and Down (or `k` and `j`), Enter, Esc.
- Without the interface: `bssh theme` lists them, with a mark at the one that counts and who named it; `bssh theme NAME` keeps one.

```
$ bssh theme
* default        Default: the terminal's own ground and text
  catppuccin     Catppuccin: Mocha, Latte
  dracula        Dracula: dark
  nord           Nord: dark
  gruvbox        Gruvbox: dark, light
  solarized      Solarized: dark, light
  tokyo-night    Tokyo Night: Night, Light
  high-contrast  High contrast: dark, light
  none           No colour: bold, faint and inverted only
* the look that bssh came with: nothing names another theme
$ bssh theme nord
The theme is "nord" from now on: Nord (dark).
```

What is kept is one word in the file `theme` in bssh's cache directory, next to `panel` and `native_hosts`, which only the user can
write. The list, every session and `bssh theme` read it, so a theme that is chosen in one place is the theme of the others.

**Which one counts.** The first of these that names a theme:

1. `BSSH_THEME=name`, for the programs that have it in their environment.
2. `theme = "name"` in hosts.toml ([vaults.md](vaults.md) section 9): in the entry of a host for the sessions with that host, else in
   front of the first entry for all hosts and for the list. The list keeps both lines when it writes the file.
3. What was chosen last with the keys or with `bssh theme`.
4. `default`.

A choice with the keys or with `bssh theme` is noted also when 1 or 2 names another theme, and bssh says then that the other one counts
before it. A name that this bssh does not have is said (in the list, before a session, by `bssh theme`), and the next of the four
counts.

**The sides.** A theme with two sides shows the one for the terminal's ground. The list asks the terminal for its ground, as before
(section 13); `BSSH_THEME=light` or `dark` says it instead, as before. A side can be said with the theme: `solarized-light`,
`gruvbox-dark`, `catppuccin-latte`, `catppuccin-mocha`, `tokyo-night-light`, `tokyo-night-night`, wherever a theme is named. A theme
with one side (Dracula, Nord) shows it on every terminal.

A session does not ask the terminal for its ground: the answer would arrive among the keys that are meant for the server. There the
side is the one that was said with the theme or with `BSSH_THEME`, else what `COLORFGBG` says, else the dark one. So in a light
terminal that sets no `COLORFGBG`, a theme with two sides can show its light side in the list and its dark side in a session, until
the side is said with it (`bssh theme solarized-light`).

**The ground.** A theme other than `default` and `none` has a ground and a text of its own, and paints them: the whole window of the
list, the whole window of a page in a session, and the 29 columns of the panel, from the first row of the window to the last. The
column between the shell and the panel, and the shell, keep the terminal's ground. `default` paints no ground, so a terminal with a
picture or a see-through ground keeps it there.

The ground is painted cell by cell, with the same orders that colour a letter. bssh never changes the colours of the terminal itself
(its palette, its own text and ground), so there is nothing to put back: after quitting, after a session, and after a kill or a
crash, the terminal has the colours that it had. What bssh paints stands on the terminal's other screen, which goes with it.

**With fewer colours.** With 256 colours a theme uses the nearest of them, for the ground too. With 16 colours the terminal's own
scheme is the theme already, and with `NO_COLOR` there is none: there a theme changes nothing, the look is the one of section 13, and
the themes say so where they are chosen. `none` is that look without colour in every terminal.

**Your own.** A file `theme.toml` beside hosts.toml (`~/.config/bssh`; the other systems as in [vaults.md](vaults.md) section 9)
makes the theme `own`. It has lines of `name = "#rrggbb"`:

| Name | What has this colour |
| --- | --- |
| `ground`, `text` | the ground that is painted, and ordinary text on it. Without `ground` both stay the terminal's own |
| `strong` | names, titles, the keys in the last line |
| `dim` | labels, the words beside keys, what is only good to know |
| `accent` | bssh's mark, the chosen host's name, the frame of what is open |
| `good`, `warning`, `bad` | what is in order; what waits or is worth a look; bad news |
| `frame` | frames |
| `bar` | the ground of the first and the last line |
| `chosen`, `chosen_text` | the ground of the chosen line, and its text |
| `button`, `button_text` | the ground of a button, and its text |

```
# ~/.config/bssh/theme.toml
ground = "#101820"
text   = "#e0e6f0"
accent = "#ffcc00"

[light]
ground = "#fff8e8"
accent = "#7a3b00"
```

Lines before the first section are for both sides; `[dark]` and `[light]` are for a terminal with such a ground. A colour that the
file does not name is the one of `default` for a ground like the file's; a `ground` without a `text` gets a text that reads on it.
bssh does not check the contrast of your colours. The file is read by the rules for hosts.toml: a plain file of yours, in a directory
of yours, that nobody else can write to. A mistake is named with its line, in bssh's own words (`theme.toml is not used: line 3: a
colour is written as "#rrggbb", in quotes`): in the list when it opens, before a session, by `bssh theme` and where the themes are
chosen. Then the file is not used at all and the look is `default`. Nothing of the file reaches the terminal but the colours: no
name, no value, no comment.

**How well they read.** For every built-in theme and each of its sides a test works out the contrast (as WCAG 2 defines it) of:
text, strong and dim text, the accent, good, warning and bad on the ground; text, strong and dim text and the accent on the bar; the
text of the chosen line and of a button on theirs. Each is at least 4.5 to 1, in `high-contrast` 7 to 1. Frames may be less, and are
at least 1.5 to 1. With 256 colours the text on the ground keeps 4.5 to 1 and everything else at least 3 to 1: the nearest of 240
colours is not always near. A colour still never says something alone (section 13).

So that this holds, some colours are not the ones of their palette. They keep the hue and are a little lighter on a dark ground, or
darker on a light one:

| Theme | What differs from its palette |
| --- | --- |
| `default`, light | warning `#8a5a00` is `#895900` and dim `#5f6673` is `#5d6370`: two shades that no eye tells apart |
| Catppuccin Latte | accent (mauve) `#8839ef` is `#8738ed`, good (green) `#40a02b` is `#327d22`, warning (yellow) `#df8e1d` is `#7c4f10`, dim (subtext0) `#6c6f85` is `#65687c` |
| Dracula | dim: the comment colour `#6272a4` has 3 to 1, so it is `#8390b7`; the comment colour itself is the frame. The bar is its ANSI black `#21222c` |
| Nord | bad (nord11) `#bf616a` is `#cf888f`; dim: nord3 `#4c566a` is for comments on the editor's ground and too faint for labels, so it is `#a9aeb7` |
| Gruvbox, dark | bad `#fb4934` is `#fb533f`, dim (light4) `#a89984` is `#aea08c` |
| Gruvbox, light | accent (orange) `#af3a03` is `#ad3903`, good `#79740e` is `#75700e`, warning `#b57614` is `#724a0d`, dim (dark4) `#7c6f64` is `#6b5f56` |
| Solarized, dark | text is base1 `#93a1a1` (base0 has 4.1 to 1 on base03); accent and button (blue) `#268bd2` is `#4b9fda`, warning (yellow) `#b58900` is `#c7a63e`, bad (red) `#dc322f` is `#e56462`, dim (base0) `#839496` is `#8b9b9d` |
| Solarized, light | text (base01) `#586e75` is `#576c73`; accent and button (blue) `#268bd2` is `#1e6da5`, good (green) `#859900` is `#687800`, warning (yellow) `#b58900` is `#7c5e00`, bad (red) `#dc322f` is `#d5302e`, dim (base00) `#657b83` is `#586c73` |
| Tokyo Night | dim: the comment colour `#565f89` is `#7b82a3`. The bar is the side bar of the editor theme, `#16161e` |
| Tokyo Night Light | warning `#8f5e15` is `#784f12`, dim `#6c6e75` is `#5c5e64`; the bar is `#d6d8df`, the frame `#b5b7bd` is bssh's |

The ground of the chosen line in Solarized and Tokyo Night is the theme's blue mixed into its ground, since the palettes have no
colour for it.

**Sources and licences.** bssh has only the colour values of these palettes, in `client/plan/theme.blood`, and none of their files.

| Palette | Its authors and licence |
| --- | --- |
| Catppuccin | MIT. Copyright (c) 2021 Catppuccin. `palette.json` of github.com/catppuccin/palette |
| Dracula | MIT. Copyright (c) 2023 Dracula Theme. The specification at draculatheme.com/spec |
| Nord | MIT. Copyright (c) 2016-present Sven Greb. github.com/nordtheme/nord |
| Gruvbox | MIT/X11, as its README says. Pavel Pertsev (morhetz). `colors/gruvbox.vim` of github.com/morhetz/gruvbox |
| Solarized | MIT. Copyright (c) 2011 Ethan Schoonover. github.com/altercation/solarized |
| Tokyo Night | MIT. Copyright (c) 2018-present Enkia. github.com/tokyo-night/tokyo-night-vscode-theme |

**Not there.** A theme does not reach the questions that bssh asks as plain lines (a password, a host key, a code), nor `bssh vault`
and the other commands that print: they are text in the terminal's colours, like `ssh`. Themes of other programs cannot be read in.

## 17. Graphical programs (X11)

```
$ bssh -X me@server.example
me@server:~$ xclock
```

A program that runs on the server shows its window on this computer. It works with a bssh server and with an ordinary one. It is off by default, on
both sides: the server's administrator has to write `X11Forwarding yes` (server.md section 3; `sshd` has the same line), and the program
`xauth` has to be installed there.

| To switch it | Untrusted | Trusted | Off |
| --- | --- | --- | --- |
| On the command line | `-X` | `-Y` | `-x` |
| In hosts.toml, for a host or in front of the first one for all | `x11 = true` | `x11 = "trusted"` | `x11 = false` |
| In ssh_config | `ForwardX11 yes` | that, and `ForwardX11Trusted yes` | `ForwardX11 no` |

The command line comes first, then hosts.toml, then ssh_config, separately for the two questions *whether* and *how much*. So `-X` is
trusted where hosts.toml says `"trusted"`, or ssh_config says `ForwardX11Trusted yes`, as with `ssh`; some systems ship that line for all hosts. bssh says so in one line then:
`-X gives full access here, because ...`. `x11 = true` in hosts.toml overrules ssh_config, and so does `x11 = false`, with which `-X` is always the untrusted one. A word there that bssh
does not know, or a hosts.toml that is there but cannot be used, because it cannot be read or others may write to it or its directory, counts as `false` and is said; ssh_config is not asked in its place. `bssh -G` shows what ssh_config and the command line give, and the page
of `Ctrl+]` `s` what the session has.

**What the two mean.**

- **Untrusted** (`-X`): the programs can show windows and take what you type into them. The X server keeps them away from what is in the windows
  of your own programs, from your keys there, and from their clipboard. It does not hide everything: they still see which windows there are, and can read what your programs have
  written at the root window, such as the settings of the desktop, and the old cut buffers, into which a few programs copy what you mark. Some programs do not run that way, or run badly: they ask for something that an untrusted one does not get.
- **Trusted** (`-Y`): the programs can do everything on your display that your own programs can. **They can read every key that you type and
  everything on your screen, in all windows, and type for you.** So can the administrator of that server, and whoever has broken into it or into your account there. Use it only for a
  server that you trust as much as this computer.

**If there is no untrusted access, X11 stays off** and bssh says why. It never takes the trusted one in its place; old versions of `ssh` did that.
Not every X server can tell the two apart: it needs the extension SECURITY, and the Xwayland of many desktops with Wayland is built without it. There
`-X` says that it is not possible, and the choice is between `-Y`, with all that it means, and nothing. The session goes on without X11 in any case.

**What bssh does.** It reads `DISPLAY` as `ssh` does (`:0`, `unix:0.0`, `host:10.0`, or the path of a socket, as macOS has it) and asks `xauth` (`XAuthLocation`) for the
cookie, the secret that opens this display. For `-X` it has `xauth` make a second one that opens it only for untrusted programs. Neither ever leaves this
computer: the server gets a random number in its place. Each connection of a program has to bring that number, and bssh puts the real cookie
in only then. Whoever comes without it is turned away before a byte reaches your display, and bssh says so once. Everybody with an account on the server can connect there, so who
says nothing has little time (10 seconds at a bssh server, 20 at an ordinary one), and when all places for those who wait are taken, the one that waits longest goes. Somebody who connects there without a pause can still
keep a program of yours out now and then, as with `ssh`.

For `-X` bssh also makes a connection of its own to the display, at the start: it asks for something that only trusted programs get, and goes on only if the display refuses that.
This connection stays as long as the session has X11, and bssh asks the same again on it before each program. If it has ended, or no answer comes within 3 seconds, the display may have begun anew and not know the untrusted cookie any more. Many desktops let every program of their own
user in without a cookie, and with full access; so bssh lets no program in from then on and says `X11 is off now`. A new session asks the display again.

A display of this computer has to belong to root or to you: who was quicker than the X server could wait at its socket for the cookie. When the session begins, bssh looks at the socket in the file system and, on Linux, at who answers at
its abstract name (`@/tmp/.X11-unix/X0`), where `xauth` and other programs go first. If one of them is somebody else's, X11 stays off. A display with an address (`host:10.0`, `127.0.0.1:0`) has no such check.

**For how long.** After `ForwardX11Timeout` (20 minutes if nothing is set) an untrusted display takes no new programs. The windows that are open stay, and a new session begins from the start. With
`0` bssh sets no end. The X server forgets the untrusted cookie a minute after the session and its last window have ended. Trusted ones have no end.

**When the connection is lost** (section 8), the windows stand still and go on when it is back, on a bssh server. Nothing is lost or doubled.
An ordinary server has no such thing: they are gone, as with `ssh`.

**When you leave the session or another client takes it over** (section 10), graphical programs lose their windows for good, and most of them end. bssh says so
before, if there are any. Also after a new login that a lost connection made necessary. `DISPLAY` stays set in the shell that goes on, but leads nowhere from then on, also after `bssh attach`: a program that is started there
says that it cannot open the display. Begin a new session for graphical programs.

**After `exit`** bssh waits while windows of the session are still open, says so, and ends with the last one. Ctrl-C ends it at once.

**Your typing goes first.** What windows draw is sent only when nothing else waits, and only a little of it is under way at a time. So a window
that draws all the time is slower than with other programs, and the shell beside it stays usable. Measured with a line of 20 Mbit/s and 20 ms there and
back, the time until a typed key is back while a window draws as fast as it can, and how much the window gets:

| | Quiet | While the window draws | The window gets |
| --- | --- | --- | --- |
| bssh, bssh server | 22 ms | 24 ms | 10 Mbit/s |
| bssh, `sshd` | 22 ms | 31 ms | 15 Mbit/s |
| `ssh`, bssh server | 31 ms | 85 ms | 18 Mbit/s |
| `ssh`, `sshd` | 29 ms | 851 ms | 18 Mbit/s |

One window gets at most 64 KiB for each time there and back, as with `ssh`: at most 5 Mbit/s with 100 ms. X11 needs many answers for one picture, so programs
that are fine in the same house can be slow across a country, whatever carries them. What windows draw is never compressed.

**On Windows** there is no X server unless you installed one, and bssh brings none. If one runs, set `DISPLAY` to where it takes connections, for example
`127.0.0.1:0.0`, and `XAuthLocation` if it has an `xauth`. Without `DISPLAY` and with `-X` or `-Y` bssh says that X11 is off because it needs an X server on this computer, and goes on. `-X` needs an `xauth`; `-Y` does without if the X
server takes programs of this computer without a cookie. Not tried with a real one yet.

**The clipboard on Windows.** A bssh for Windows that brings its own X server is being prepared. There programs of the server will not get to the clipboard of Windows, neither to read nor to set it,
unless you say so: `x11_clipboard = true` in hosts.toml, for a host or in front of the first one for all, or for one call `bssh --x11-clipboard -X server`; `--no-x11-clipboard` is the opposite.
Anything but `true` or `false` counts as `false`. Until then, and with a display that is not bssh's own, as always on Linux, this changes nothing: that display decides by itself who uses its clipboard. `-v` says so.

**What stops it.** bssh says one sentence that begins with `X11 is off:`, and the session goes on without:
the server's settings, the line of your key in `authorized_keys` (`restrict`, `no-X11-forwarding`), no `xauth` there or here, no `DISPLAY` here (only said
with `-X` or `-Y`), no untrusted access, a display that is somebody else's. An ordinary server gives no reason, so bssh names the usual ones. With the panel
(section 15.1) the sentence is among the first lines beside it, the panel says `X11 off` for as long as the session lasts, and `Ctrl+]` `s` says why. At most 32 connections of programs are open at a time.

## 18. The remote desktop of a host

A host that has a remote desktop (RDP: every Windows that allows it, `xrdp` on Linux) can show it on this computer through the
connection that bssh has. It is what `bssh -L 3390:127.0.0.1:3389 host` and a viewer started by hand do, without the two steps.

```
bssh desktop anna@server              the desktop of that host in a viewer here, and nothing else
Ctrl+] r                              the same from a session
Ctrl+K                                the same from the list of hosts, for the chosen host
```

**Whether there is one.** In a session that a person has at a terminal, bssh asks the host once, after the shell has begun: it opens a
connection to `127.0.0.1` port 3389 there, as `-L` would, sends the first message of a viewer, and reads the answer. Only the answer of a
remote desktop counts; an SSH or web server at that port is none. This needs nothing from the server but forwarding, so it works with a
bssh server, with `sshd` and with the SSH server of Windows. Nobody waits for it: the shell is there before, and after five seconds
without an answer bssh gives up. If there is none, or the server forwards nothing, bssh says **nothing at all**. If one answers, the panel
has a line `Desktop  Ctrl+] r`, and the page about the session (`Ctrl+]` `s`) says it too. bssh does not ask when it is called as
`ssh`, for a command, in a pipe, with `-e none` or where it cannot show the panel's key.

**Opening it** is only ever your doing: the key, the command, or the list. Nothing that a server sends opens anything here. bssh then

1. listens at a port of `127.0.0.1` on this computer, and only there: nobody else in the network gets to it. As with `-L`, other
   accounts of this computer could connect there; they get to the login of the desktop and no further. The port is between 20000
   and 29999 and is the same one for a host every time, so that what a viewer remembers about an address is about one host;
2. passes every connection to it on to `127.0.0.1` port 3389 of the host;
3. starts a viewer with that address, and says what it did:

```
[The desktop of server is at 127.0.0.1:23456 on this computer until the viewer or this session ends. mstsc is started. Log in there as anna.]
```

You type the password in the viewer. bssh never has it, never passes one on, and stores nothing about the desktop. Pressing the key again
while the viewer is open says so and starts no second one. When the viewer ends, the port is closed; when the session ends, it is closed
as well, and the viewer loses its connection. `bssh desktop` ends when the viewer does, or with Ctrl+C, with status 0; without a desktop
on the host it says why and ends with 255.

**The viewer.**

| System | What bssh starts |
| --- | --- |
| Windows | `mstsc /v:127.0.0.1:PORT`, the Remote Desktop Connection of Windows, from the directory of Windows itself |
| Linux and others | the first of `sdl-freerdp3`, `sdl-freerdp`, `xfreerdp3`, `xfreerdp` that is in the `PATH`, with `/v:127.0.0.1:PORT /u:ACCOUNT /t:"HOST - bssh" /cert:tofu -clipboard` |
| no viewer found, and macOS without FreeRDP | none: bssh says the address, for any viewer that you start yourself. The port stays until the session ends |

What the viewer is told comes from bssh and from your own command line and files, never from the server. The account and the name of the
host are passed on only if they are plain names: letters, digits, `.`, `_`, `-`, and `@` or `\` in an account. Anything else is left out,
and the viewer asks. No shell is between bssh and the viewer.

With FreeRDP: no drives, printers, cards or sound are shared, and **no clipboard** unless you say so (below). `/cert:tofu` takes the
certificate of the desktop the first time and refuses another one later, as bssh does with the key of a host; the way there is bssh's
own connection, whose host key was checked. From a session the viewer has no terminal, so `sdl-freerdp`, which asks in a window, comes
first; `xfreerdp` asks for the password in the terminal and gets one only with `bssh desktop`, where the terminal is the viewer's. If a
viewer ends within five seconds, bssh says that `bssh desktop HOST` shows what it says.

**On Windows**, why no file. A `.rdp` file could name the account and switch the clipboard off. But since the updates of April 2026
Windows shows a warning at every start of a file that is not signed by a publisher it trusts ("Caution: Unknown remote connection"),
with no way to switch it off for one file. Tried with Windows 11 (build 26300): `mstsc /v:` connects at once, without a question, and a
file brings the warning before anything else. So bssh gives the address and nothing else. Two things follow:

- The name of the account is not filled in. bssh says which one it logged in as.
- What the viewer shares with the desktop is what **its own options** say (`Show Options`, `Local Resources`), and as Windows comes
  that is the clipboard, the printers and smart cards, not the drives. `desktop_clipboard` and `--desktop-clipboard` have no effect there, and bssh
  says so. To share nothing, switch it off in the viewer once and save that as the default.

**Settings**, in hosts.toml, in the entry of a host or in front of the first entry for all hosts (vaults.md section 9):

| Line | Meaning |
| --- | --- |
| `desktop = false` | bssh does not ask by itself whether there is a desktop. The key and `bssh desktop` still work |
| `desktop_port = 3390` | the port of the desktop on the host, if it is not 3389 |
| `desktop_clipboard = true` | one clipboard for this computer and the desktop (FreeRDP). For one call: `bssh --desktop-clipboard ...`, and `--no-desktop-clipboard` for the opposite, as the first words after `bssh`. What cannot be read there counts as `false` |

**What the server notes.** The question is a forwarded connection like any other. Where no desktop listens, an OpenSSH server writes a
line to its log at every such login (`connect_to 127.0.0.1 port 3389: failed.`); a bssh server writes nothing. `desktop = false` in
front of the first entry of hosts.toml stops the question for all hosts.

**What stops it.** A server that forwards nothing (`AllowTcpForwarding no`, `restrict` or `no-port-forwarding` at the key), a desktop
that listens only at another address of the host, or none at all. The key then says which it was, in the server's words.

**Limits.** Tried on Linux and on Windows with something that answers like a desktop and, on Windows, with the real `mstsc`, which got
through bssh's way to it. Not tried yet: a real desktop behind it, a real FreeRDP, and macOS. Sound, video and a second monitor are the
viewer's business; bssh carries bytes. Over a bssh server the desktop survives a short loss of the connection only as far as the viewer
connects again by itself: the port stays, the connections in it do not.
