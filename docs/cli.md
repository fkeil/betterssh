# Better SSH: the command line

**The rule: whoever knows `ssh` already knows `bssh`.** Replace `ssh` with `bssh` and the command means the same.
If bssh cannot do what an option asks, it says so and stops. It never quietly does something else.

```
bssh user@server                      a shell, as with ssh
bssh server                           user, port and key from ~/.ssh/config
bssh -p 2222 user@server uptime       one command, exit status passed on
bssh                                  no arguments, in a terminal: the host list
```

## 1. Servers you already use

Nothing to import, register or convert. For `bssh user@server`, bssh uses what `ssh` uses:

| | Source |
| --- | --- |
| Known servers | `~/.ssh/known_hosts` and the system file (protocol.md 4.9). A server `ssh` knows gives no question. |
| Home directory | that of the account, as in `ssh`, whatever `$HOME` says. For bssh's own tests `BSSH_TEST_HOME` names another one. It must belong to the user, and nobody else may write to it, or bssh does not start; for root it is ignored |
| Host aliases | `~/.ssh/config`, then `/etc/ssh/ssh_config` (section 4) |
| Keys | the ssh-agent, then `IdentityFile` or the usual files in the order of `ssh` (`~/.ssh/id_rsa`, `id_ecdsa`, `id_ed25519`) |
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

bssh has commands of its own: `attach`, `sessions`, `vault`, `mfa`, `scp`, `sftp`, `help`, `version`.

- They count only as the **very first** argument. After any option, or with `user@`, a word is a host:
  `bssh me@vault` and `bssh -- vault` connect to a host named `vault`.
- If such a word is also a host alias in ssh_config or hosts.toml, the subcommand still runs, and one line on
  stderr says how to reach the host.
- **Called as `ssh`** (alias, link or copy of the program with that name), bssh has no subcommands and no host
  list. Every word means what it means to `ssh`, and no arguments prints the usage text. For an alias, which
  the program cannot see, use `alias ssh='bssh --as-ssh'`.
- bssh never replaces the system's `ssh` by itself. Doing that is the user's choice.

## 3. Options

Short options have OpenSSH's meaning or none. bssh's own options are always long (`--password`, `--as-ssh`).
Options can be joined and can carry their value as in OpenSSH (`-tt`, `-p2222`, `-oPort=2222`), and are also
read after the host name, up to the command.

| Options | v1 |
| --- | --- |
| `-p` `-l` `-i` `-F` `-o` `-L` `-N` `-n` `-t` `-tt` `-T` `-s` `-e` `-E` `-q` `-v` `-4` `-6` `-b` `-G` `-V` | As in OpenSSH. `-V` prints bssh's own version. |
| `ssh://user@host:port` | Accepted |
| `-a` `-x` `-k` | Accepted. They switch off things bssh does not have. |
| `-C` | Accepted, one line with `-v`: v1 does not compress (protocol.md Q1) |
| `-J [user@]host[:port][,...]` | As in OpenSSH, see section 6 |
| `-W host:port` | As in OpenSSH: stdin and stdout go to that place, as the server reaches it, and no program is started. Implies `-N`, `-T`, `ExitOnForwardFailure` and `ClearAllForwardings`. Good for a `ProxyCommand` of another program. A socket file instead of `host:port` is refused. |
| `-A` `-X` `-Y` `-R` `-D` `-w` `-f` `-g` `-M` `-S` `-O` `-I` `-K` `-c` `-m` `-B` `-P` `-Q` | Stop with exit 255 and name the option |

Escape keys after Enter are OpenSSH's: `~.` disconnects, `~?` lists them, `~~` sends one `~`. On a bssh server
`~d` detaches: the session goes on without bssh for as long as the server keeps it. bssh first says what that means, which
forwarded connections end and that this version cannot come back to the session (`bssh attach` does not exist yet); `~d` once more
does it, and the exit status is 0. Without a terminal, or where the server keeps no sessions, `~d` goes to the program like any other
key, and `~?` does not list it.

## 4. ssh_config

A `ProxyCommand` or `Match` somewhere in the file is no reason to stop.
Many systems ship such lines for other hosts: Ubuntu's own files do. bssh reads the files as OpenSSH does (first
value wins, `Include`, patterns) and then looks only at what **applies to this host**:

| Option that applies to the host | bssh |
| --- | --- |
| `HostName` `Port` `User` `IdentityFile` `IdentitiesOnly` `IdentityAgent` `UserKnownHostsFile` `GlobalKnownHostsFile` `HostKeyAlias` `StrictHostKeyChecking` `BatchMode` `ConnectTimeout` `AddressFamily` `BindAddress` `LocalForward` `ClearAllForwardings` `RequestTTY` `RemoteCommand` `SendEnv` `SetEnv` `EscapeChar` `LogLevel` `HashKnownHosts` `PreferredAuthentications` `PubkeyAuthentication` `PasswordAuthentication` `KbdInteractiveAuthentication` `NumberOfPasswordPrompts` `ConnectionAttempts` `ExitOnForwardFailure` `SessionType` `StdinNull` `RekeyLimit` `RefuseConnection` `RequiredRSASize` `ServerAliveInterval` `ServerAliveCountMax` | Honoured. The two `ServerAlive` options have no effect on the native protocol, which has probes of its own (protocol.md 7.3). `RequiredRSASize` below 2048 counts as 2048. |
| `RevokedHostKeys` | Honoured for a file with public keys, for both protocols. A binary revocation list (KRL), or a file that cannot be read: stop. |
| `Match` with `all`, `host`, `originalhost`, `user`, `localuser` | Evaluated |
| `Match` with anything else | Stop, name the line: bssh cannot know whether it applies |
| `ProxyJump` | Honoured, see section 6 |
| `ProxyCommand` other than `none` | Stop: connecting directly would take another route than the user set up. For the old form `ssh -W %h:%p HOST` the message suggests `ProxyJump HOST`. |
| `StrictHostKeyChecking no` or `off` | An unknown key is accepted as in OpenSSH. A **changed** key still stops, and so does an unknown key of a host covered by a `@cert-authority` line (protocol.md 4.9); both are stricter. |
| Algorithm lists (`Ciphers`, `KexAlgorithms`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`) | Honoured, see below |
| `CanonicalizeHostname` other than `no`, `KnownHostsCommand` other than `none`, `BindInterface`, `ForkAfterAuthentication yes` | Stop: they decide which host is meant, which key is right or which way the connection goes |
| Options for something bssh lacks: `ForwardAgent` `ForwardX11` `ForwardX11Trusted` `RemoteForward` `DynamicForward` `Tunnel` `LocalCommand` with `PermitLocalCommand yes` `CertificateFile` `PKCS11Provider` `SecurityKeyProvider` `CheckHostIP yes` `ObscureKeystrokeTiming` other than `no` | The connection is made without it, with one line on stderr |
| `GSSAPI*` `Control*` `TCPKeepAlive` `Compression` `IPQoS` `AddKeysToAgent` `UpdateHostKeys` `VisualHostKey` `VerifyHostKeyDNS` `FingerprintHash` `NoHostAuthenticationForLocalhost` `Hostbased*` `EnableSSHKeysign` `KbdInteractiveDevices` `CASignatureAlgorithms` `SyslogFacility` `LogVerbose` `WarnWeakCrypto` `VersionAddendum` `ChannelTimeout` `EnableEscapeCommandline` `ProxyUseFdpass` `StreamLocalBind*` `TunnelDevice` `GatewayPorts` `PermitRemoteOpen` `XAuthLocation` `ForwardX11Timeout` `Tag`, the other `Canonical*` options, and everything OpenSSH itself ignores as deprecated or unsupported | No effect on where or how safely the connection goes: ignored, one line with `-v` |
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
  status line, no offers. Only the remote program's bytes go to stdout.
- Questions go to the terminal device, messages to stderr. With `BatchMode=yes` or without a terminal nothing is
  asked: bssh fails with a message.
- Exit status: that of the remote command, or 255 if bssh itself failed.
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
- Jump hosts: all four rows of the table with the network cut; a jump host that connects the client to a wrong
  target (must fail the host key check); a jump host that refuses the channel; two jumps.

## 8. When the connection is lost

With a bssh server the session outlives its connection. bssh connects again by itself, and nothing is lost or comes twice:
output, input, forwarded connections (`-L`, `-W`) and the exit status.

- **In a terminal** nothing is shown for a pause of less than three seconds. After that the top row says for how long the server
  has not answered. What you type is kept and sent later. The row disappears when the connection is back, and the program gets a
  change of size, so that it paints the screen again.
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
- It ends with status 255 when the server has ended or forgotten the session. If the server had not yet confirmed the command,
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
| Agent | `\\.\pipe\openssh-ssh-agent`, or what `SSH_AUTH_SOCK` or `IdentityAgent` says. The pipe must belong to the user, SYSTEM or an administrator |
| Key files | As in Microsoft's `ssh`: the owner is the user, SYSTEM or Administrators, and nobody else has access. Otherwise bssh does not use the key and prints the commands that put it right |
| `TERM` | `xterm-256color`, unless the variable is set |

**The window.** bssh does not clear the screen, has no screen of its own, and leaves the mouse to the terminal: selecting, copying, pasting,
the wheel and scrolling back work as with `ssh`. A remote program that asks for the mouse gets it. If the connection dies while such a
program runs, bssh switches off what the program had switched on.

**Different from Microsoft's `ssh`**

- No `ProxyCommand` and no `-f`, as on Linux. `ProxyJump` works, and starts no second program.
- `~^Z` does nothing but say so: Windows cannot suspend a program.
- At a question, Ctrl-D ends the input as Ctrl-Z does.
- Ctrl-Break and a closed window end bssh at once, and the session on the server with it. Detach with `~d` first to keep it.
