# bssh-server

The server for Linux. In this first stage it speaks SSH-2 only: `ssh`, `scp`, `sftp`, `git` and `rsync` of any other machine
use it like an ordinary `sshd`. The bssh protocol (protocol.md) follows in the next stage; the processes are already the ones
it needs. Section 6 lists what is not there yet.

## 1. Try it as an ordinary user

Without root the server lets in only the account that runs it, and only with keys. It needs a host key of its own.

```
ssh-keygen -t ed25519 -N '' -f ~/.config/bssh-host
printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s\n' ~/.config/bssh-host > ~/.config/bssh-server.conf
bssh-server -f ~/.config/bssh-server.conf
```

`ssh -p 2222 127.0.0.1` then logs in with the keys in `~/.ssh/authorized_keys`.

## 2. Install it next to a running sshd

The server uses a port of its own, so `sshd` stays as it is and remains the way back in. Do all of this as root.

1. The program and an account that owns nothing. The processes that talk to strangers and that hold the host keys run as it.

   ```
   install -m 755 out/bssh-server /usr/local/sbin/
   useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin bssh
   ```

2. PAM's rules. Those of `sshd` fit. Without this file PAM refuses every login.

   ```
   cp /etc/pam.d/sshd /etc/pam.d/bssh
   ```

3. The settings, in `/etc/bssh/server.conf`. This is enough:

   ```
   Port 2222
   ```

   The host keys are those in `/etc/ssh`, so clients that know the machine see no change. `ssh` keeps a line for each port in
   `known_hosts`, though, and asks once for the new one.

4. `bssh-server -t` says whether the settings can be used. Then start it, for example with this
   `/etc/systemd/system/bssh.service`:

   ```
   [Unit]
   After=network.target

   [Service]
   ExecStartPre=/usr/local/sbin/bssh-server -t
   ExecStart=/usr/local/sbin/bssh-server
   # Only the listener: sessions go on when the server is restarted.
   KillMode=process
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

The server writes its log to stderr, which systemd keeps in the journal. The lines are worded like those of `sshd`, so filters
like fail2ban's need little change. Changed settings count after a restart; there is no reload yet.

## 3. Settings

Lines of a keyword and its values, as in `sshd_config(5)`, with the same keyword where the meaning is the same. The first line
with a keyword counts, unless it may be repeated. Quotes, `=`, comments and capital letters mean what they mean for `sshd`.
**An unknown keyword is an error**, and the server does not start. So is a value that `sshd` takes and this server does not: a
setting that is silently ignored may be the one that was meant to protect something. `-f FILE` reads another file.

| Keyword | Default | |
| --- | --- | --- |
| `Port` | 22 | May be repeated. |
| `ListenAddress` | all | A numeric address, with `:port` if needed. May be repeated. |
| `HostKey` | `/etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key` | May be repeated, and replaces the defaults. |
| `AuthorizedKeysFile` | `.ssh/authorized_keys .ssh/authorized_keys2` | `%h`, `%u`, `%U`, `%%`; `none`. No `~` and no patterns. |
| `PermitRootLogin` | `prohibit-password` | Or `forced-commands-only`, `no`. For `yes` see `PasswordLoginPrivileged`. |
| `PasswordLogin` | `until-key` | `until-key`: a password is good until the account has a key (auth.md A2). `always`, `never`. |
| `PasswordLoginPrivileged` | `no` | Whether that also holds for root. |
| `PasswordChange` | `yes` | An expired password can be changed while logging in, with the method keyboard-interactive. |
| `UsePAM` | `yes` | `no`: no passwords. As for `sshd`, an account that has expired or whose password is locked (`!`) is closed then, and only root gets in while `/etc/nologin` exists. |
| `PAMServiceName` | `bssh` | The file in `/etc/pam.d`. |
| `NetUser` | `bssh` | The account that owns nothing. |
| `LoginGraceTime` | `120` | At most a day; `0` is not possible. |
| `MaxAuthTries` | 6 | Three of them may be passwords. |
| `MaxStartups` | `10:30:100` | Connections without a login. A server that may only have few open files lowers it to a quarter of them, and says so in the log. The signer needs one open file for each connection and session. |
| `PerSourceMaxStartups` | 8 | The same for each address (IPv6: each /64), or `none`. |
| `PerSourcePenalties` | `yes` | Shuts out an address for a while after failures, for as long as `sshd` does by default. As there, a login request that the net process refuses by itself (an unknown method or algorithm) counts as none. Only `yes` and `no`. |
| `AcceptEnv` | `LANG LC_*` | `*` only at the end. May be repeated. As for `sshd`, `none` is only a name, so no variable of any use is taken then. |
| `PermitUserEnvironment` | `no` | Whether `environment=` in `authorized_keys` counts. |
| `AllowTcpForwarding` | `yes` | `yes`, `all` and `local` mean the same, as there is no remote forwarding yet; or `no`. |
| `PermitTTY` | `yes` | |
| `Subsystem` | `sftp /usr/lib/openssh/sftp-server` | Only `sftp`, and no `internal-sftp`. The user's shell runs the program. |
| `HomeDirectory` | | Only without root: a home directory instead of the account's own, for tests. |

In `authorized_keys` these options count: `command=`, `restrict`, `pty`, `no-pty`, `port-forwarding`, `no-port-forwarding`,
`permitopen=`, `from=` (addresses, no host names), `expiry-time=`, `environment=`, `no-touch-required`, `verify-required`. A
line with an option that the server does not know lets nobody in (protocol.md 5.7).

## 4. Processes

One program, which starts itself again for each role (auth.md A4.1). `ps` shows the role.

| Process | Runs as | Does |
| --- | --- | --- |
| `bssh-server` | root | Takes connections and starts net processes, within the limits. Reads nothing from a client. |
| `=sign` | `bssh`, confined | Has the host keys, and signs only what a key exchange needs. |
| `=net`, one per connection | `bssh`, confined | Talks to the client until the login is through. Decides nothing. |
| `=help` | root | Counts, delays and decides, with the two below. |
| `=check`, one per question | root, then the account | Reads the account's key files and checks a signature. |
| `=login`, one per login | root | PAM. Stays as the parent of the session and closes PAM's at its end. |
| `=session`, one per login | the account | The connection from then on: programs, terminals, forwarding. |
| `=find`, one per name | the account | Looks up the host name of a forwarded connection, because that may wait for the network. After 20 s the session gives up on it. |

Without root all of them run as the one account, and are confined just the same.

- *Confined* means: no privileges and no way to get any, no new files or processes, and a list of permitted system calls;
  anything else ends the process.
- After the login the net process packs the whole connection, hands it to the session process and ends. Root's processes never
  hold the keys of a connection, and no process that has talked to a stranger runs as the account.
- A session has the account's groups and, with PAM, those that a module adds, but never those of whoever started the server.
- Descriptors that a process does not need are closed. Passwords are wiped as soon as they have been checked.
- As root, the processes with keys in them lock their memory, so that nothing reaches the swap space, if the system allows it.
- When the server is stopped, sessions go on, and so does the signer, because they need new keys now and then.

## 5. What is different from sshd

- Passwords stop working for an account that has a key in its `authorized_keys`, and never work for root, unless the settings
  say otherwise. The log says so; the client only sees a no.
- A no to a password takes 2 to 2.5 seconds, and is the same for every name. Too many wrong passwords from one address, or for
  one name, and the next ones are not even checked for a while.
- An account whose password has expired cannot log in with a key either, because SSH-2 has no dialog for that. It can with
  keyboard-interactive, as long as `PasswordLogin` lets it in with a password.
- A connection that ends sends a hang-up signal to its programs, also to those without a terminal. `nohup`, `setsid` and
  programs in the background of a shell that has ended behave as usual.
- A client that sends more than 35 KB behind a login request, without waiting for the answer, is cut off when that request lets
  it in. The protocol allows only more login requests there, which nobody needs then.
- `~/.ssh/rc` and `/etc/ssh/sshrc` are not run. `utmp` and `lastlog` are left to PAM's modules.
- With `UsePAM no`, `sshd` itself writes `utmp`, `wtmp` and `lastlog`, shows `/etc/motd` and the time of the last login, and warns
  some days before an account expires. This server does none of that. `sshd` also checks passwords against `/etc/shadow` then.

## 6. Not there yet

- The bssh protocol, and with it resume, attach and roaming; the server does not announce it.
- Second factors and registration of a key over the connection (auth.md A6 to A9).
- `Match`, `AllowUsers`, `AllowGroups`, `DenyUsers`, `Include`; PAM can restrict accounts (`pam_access`, `pam_succeed_if`).
- Remote forwarding (`-R`), forwarding of Unix sockets, the agent and X11.
- Host names in `from=`, certificates, GSSAPI, host-based login, compression.
- A server for sftp of its own: for now OpenSSH's `sftp-server` has to be installed.
- Reloading the settings, a log level, syslog.
- Addresses from which somebody has logged in, and all counters, are forgotten at a restart.
- Windows and macOS. Everything that is only for Linux is in `server/os`; `server/rules` compiles for all of them.

## 7. Tests

| | |
| --- | --- |
| `./test.sh` | Includes the next three, as an ordinary user on 127.0.0.1, with throwaway keys and a throwaway home. |
| `server/tests/daily.py out/bssh-server` | What people do every day, with OpenSSH's tools. `--client out/bssh` takes our client as the `ssh` of all of them. |
| `server/tests/liar.py out/bssh-server` | A net process that lies to the helper, the signer and the session. |
| `server/tests/attack.py out/bssh-server` | Clients that cut, damage, stall, flood and guess, and processes that get killed. Without a part's name it also runs `strangers` and `stuck`, which wait for time limits. |
| `server/tests/pam/run.sh` | PAM's questions, with wrong answers. |
| `server/tests/machine.py out/bssh-server` | As root: accounts, PAM, policies, what runs as whom, passwords left in memory, and `daily.py` again. In three virtual machines without a network, one minute. Needs `qemu-system-x86_64`, `busybox` and a kernel that you may read (`BSSH_TEST_KERNEL`). |
