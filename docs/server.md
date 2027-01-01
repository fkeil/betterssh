# bssh-server

The server for Linux. It speaks SSH-2, so `ssh`, `scp`, `sftp`, `git` and `rsync` of any other machine use it like an ordinary
`sshd`, and on the same port bssh's own protocol (protocol.md), whose sessions outlive their connection. Section 6 lists what is
not there yet.

## 1. Try it as an ordinary user

Without root the server lets in only the account that runs it, and only with keys. It needs a host key of its own.

```
ssh-keygen -t ed25519 -N '' -f ~/.config/bssh-host
printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s\n' ~/.config/bssh-host > ~/.config/bssh-server.conf
bssh-server -f ~/.config/bssh-server.conf
```

`ssh -p 2222 127.0.0.1` then logs in with the keys in `~/.ssh/authorized_keys`.

## 2. Install it next to a running sshd

The server uses a port of its own, so `sshd` stays as it is and remains the way back in. `./release.sh` makes
`out/bssh-linux-x86_64.tar.gz`; `sudo sh install.sh` in it does all of the following with port 2222, and `sudo sh install.sh remove`
takes it away again. On Debian and Ubuntu `bssh-server_amd64.deb` does the same and does not start the server: then the program is
`/usr/sbin/bssh-server`, the unit is in `/usr/lib/systemd/system`, and `/etc/pam.d/bssh` has the rules that Debian has for `sshd`. By hand, as root:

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
like fail2ban's need little change. A session of bssh's own protocol appears there with the first 8 hex digits of its name, which
are not enough to attach to it: when it begins, when its client comes back, when somebody detaches from it or attaches to it (and
which client that put out), and when somebody was refused, and why. Changed settings count after a restart; there is no reload yet.

To update the program, `install` it again (or install the new package, which does not restart anything) and restart the service. A restart leaves every session alone that has a connection at
that moment, with SSH-2 and with bssh's own protocol. **Sessions without a connection end, with their programs**: those of a
laptop that sleeps, and those that somebody has detached from. The log says how many. The sessions that go on belong to the old
program until their end: if one of them loses its connection later, it ends too, because the new server does not know it.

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
| `MaxStartups` | `10:30:100` | Connections without a login. A server that may only have few open files lowers it to a quarter of them, and says so in the log. The signer needs one open file for each connection and session of SSH-2, the helper one for each session of bssh's own protocol. |
| `PerSourceMaxStartups` | 8 | The same for each address (IPv6: each /64), or `none`. |
| `PerSourcePenalties` | `yes` | Shuts out an address for a while after failures, for as long as `sshd` does by default. As there, a login request that the net process refuses by itself (an unknown method or algorithm) counts as none. Only `yes` and `no`. |
| `AcceptEnv` | `LANG LC_*` | `*` only at the end. May be repeated. As for `sshd`, `none` is only a name, so no variable of any use is taken then. |
| `PermitUserEnvironment` | `no` | Whether `environment=` in `authorized_keys` counts. |
| `AllowTcpForwarding` | `yes` | `yes`, `all` and `local` mean the same, as there is no remote forwarding yet; or `no`. |
| `PermitTTY` | `yes` | |
| `X11Forwarding` | `no` | Whether graphical programs may show their windows at the client (`bssh -X`, `ssh -X`). The server listens at a port of 127.0.0.1 and ::1 for each session that asks, and every account of this machine can connect there; whoever does not know the session's cookie is turned away there, and by the client once more. |
| `X11DisplayOffset` | `10` | The first display number, 0 to 58000. The port is 6000 more. |
| `X11UseLocalhost` | `yes` | Always. `no` is an error: a display that the whole network can reach is not offered. |
| `XAuthLocation` | `/usr/bin/xauth` | The program that writes the cookie into the user's file, as the user. Without it there is no X11; `none` too. |
| `Mfa` | `off` | A second factor at the login: `off`, `available` (for whoever has set one up), `required`. With `user=NAME` and `group=NAME` behind it only for those; may be repeated (auth.md A7, and section 3.1). |
| `MfaAfter` | `any` | `password`: only after a password, not after a key. `user=` and `group=` as above. |
| `MfaSkVerified` | `yes` | Whether a FIDO key that has asked for a PIN or a finger is enough alone. |
| `MfaMaxAge` | `0` | After this time a session of bssh's own protocol does not come back to its client without a new login with a second factor; its terminals stay. Accounts that need none are not concerned. `0`: never. |
| `MfaStore` | `/var/lib/bssh/mfa` | A directory of root's with mode 0700, below directories that nobody else can write to. The server does not make it. |
| `NativeProtocol` | `yes` | Whether the server announces and speaks bssh's own protocol. SSH-2 is always there. |
| `Compression` | `yes` | Whether bssh's own protocol may compress what programs write, for a client that asks for it, which none does by itself. `no` forbids it for everybody. `delayed` means `yes`. protocol.md 6.6 says what somebody who watches the line learns more then. |
| `LocalAttach` | `yes` | Whether programs in a login on this server may list and attach to the sessions of their account (section 3.2). `no`, or another path for the socket than `/run/bssh/attach.sock`. A server without root needs a path. |
| `ResumeTimeout` | `1d` | How long a session of bssh's own protocol waits for its client after the connection is lost. Its programs run on meanwhile. At most a week; `0`: it ends with its connection. |
| `TerminalHistory` | 262144 | How many bytes of its newest output each terminal of such a session keeps, for a client that comes back later. At most 4194304; `0`: none. |
| `Subsystem` | `sftp /usr/lib/openssh/sftp-server` | Only `sftp`, and no `internal-sftp`. The user's shell runs the program. |
| `HomeDirectory` | | Only without root: a home directory instead of the account's own, for tests. |

In `authorized_keys` these options count: `command=`, `restrict`, `pty`, `no-pty`, `port-forwarding`, `no-port-forwarding`, `X11-forwarding`, `no-X11-forwarding`,
`permitopen=`, `from=` (addresses, no host names), `expiry-time=`, `environment=`, `no-touch-required`, `verify-required`. A
line with an option that the server does not know lets nobody in (protocol.md 5.7).

### 3.1 A second factor

Codes of an authenticator app or a password manager, and ten recovery codes (auth.md A7 to A10). It is off until the settings say
otherwise. For one account, on a server that runs:

1. `install -d -m 700 /var/lib/bssh /var/lib/bssh/mfa`, once (`install.sh` has done it), and `Mfa available` in the settings, then
   restart the service. Sessions with a connection go on. `user=` and `group=` take the name that `id` shows; the log says at the start if
   one of them counts for nobody.
2. `bssh-server mfa ticket anna` shows an enrolment code, good for 24 hours. Without one nobody can set up a second factor, or a thief with
   the password could.
3. With `ssh`, anna logs in with keyboard-interactive or a key, is asked for the code, and reads the rest there. `bssh` sets it up over the connection.
4. When all who need it have one: `Mfa required`. Programs cannot type codes, so exempt their accounts by name: `Mfa off user=backup`.

If a phone is lost, a recovery code gets its owner in. If those are lost as well: `bssh-server mfa reset anna`, and a new code.
`bssh-server mfa status` shows who has what, `mfa unlock` helps after too many wrong codes.

- The clock of the server has to be right. If it is not, codes are refused, and only recovery codes work.
- If the store is missing, damaged, full, or readable for others, nobody gets in for whom `Mfa` is not `off`. The log says why. Root
  repairs that at the console, or writes `Mfa off user=NAME` and restarts. So have a way in that does not lead through this server.
- A backup of the store has the seeds in it: whoever reads it can make everybody's codes.
- A FIDO key counts as both factors if it has asked for a PIN or a finger (`verify-required` in its line makes that a must). With only a
  touch a code is asked for. The server sees a flag and no proof of real hardware: `MfaSkVerified no` if that is not enough. A line
  `warning: the counter of the security key ...` in the log says that two devices may have the same key.
- With `ssh`, the plain method `password` is always refused for an account with a second factor, because it has no room for the code.
  `ssh` tries keyboard-interactive first, so nobody notices.

### 3.2 Sessions from a shell on the server

Whoever logs in with any SSH program can pick up a session of `bssh` there: `bssh sessions`, `bssh attach` (cli.md section 10). The server
makes the socket `/run/bssh/attach.sock` for that, and everybody on the machine may connect to it. It gives nobody more than a new login would:

- It works only in a login to this server, for the account of that login, and as long as the login lasts. Not from cron, another SSH server, after `su`
  or `sudo`, or inside `tmux`. Root sees the sessions of root.
- Keys with restrictions in `authorized_keys` cannot use it at all. A login without a second factor cannot attach once the account needs one, nor can one that
  is older than `MfaMaxAge`, whose key is gone or whose password has changed. Then a new login helps.
- The log names the process, the account and the address of the login: `bssh on the server itself: process 4711 of anna, in the login from 192.0.2.7 port 50122`.
- If the socket cannot be made, the log says why, the server tries again every few seconds, and logins go on.

## 4. Processes

One program, which starts itself again for each role (auth.md A4.1). `ps` shows the role.

| Process | Runs as | Does |
| --- | --- | --- |
| `bssh-server` | root | Takes connections and starts net processes, within the limits. Reads nothing from a client. |
| `=sign` | `bssh`, confined | Has the host keys, and signs only what a key exchange needs. |
| `=net`, one per connection | `bssh`, confined | Talks to the client until the login is through. Decides nothing. |
| `=help` | root | Counts, delays and decides, with the two below. |
| `=check`, one per question | root, then the account | Reads the account's key files and checks a signature. |
| `=login`, one per login | root | PAM, and the second factor. Stays as the parent of the session and closes PAM's at its end. |
| `=session`, one per login | the account | The connection from then on: programs, terminals, forwarding. |
| `=reserve` | `bssh`, confined | Holds what the limits refuse for 3 s, at most 16 connections and 4 of one address. Only a client that comes back to its session gets from here to the helper (protocol.md 11.3). |
| `=local`, one per `bssh attach` on the server itself | the account | Speaks with that program until it has a session. |
| `=keys`, one per change | the account | Adds a key that a client registers to the account's key file, takes it out again, or marks it as used after the first login with it (auth.md A6.4). |
| `=mfa`, one per change | root | Sets up a second factor for a client of bssh's own protocol, removes it, or makes new recovery codes. |
| `=late`, one per client from there | `bssh`, confined | Its net process. There is nothing to sign and no login. |
| `=find`, one per name | the account | Looks up the host name of a forwarded connection, because that may wait for the network. After 20 s the session gives up on it. |

Without root all of them run as the one account, and are confined just the same.

- *Confined* means: no privileges and no way to get any, no new files or processes, and a list of permitted system calls;
  anything else ends the process.
- After the login the net process packs the whole connection, hands it to the session process and ends. Root's processes never
  hold the keys of a connection, and no process that has talked to a stranger runs as the account.
- The signer computes the session id itself, with a random part of its own, and tells the helper (auth.md A4.1): so a net process
  cannot have a login signed that belongs to another connection.
- The helper knows of each session of bssh's own protocol the current id, the account and the key, and no secret. When a client
  comes back, the session checks its proof, the helper asks again whether the account and the key's line still let it in, and
  only then the connection changes hands. The options of the line count as they were at the login; if they have changed since,
  the client has to log in anew.
- A user has at most 32 such sessions, 8 of them without a connection and 16 begun with keys that may not do everything. One more ends the one that has waited longest.
- Besides these, 16 logins may wait for their first channel, 8 of them with keys that may not do everything and 4 with any one of
  those. One more ends the oldest of the same key, so such a key cannot keep the others out (protocol.md 11.3).
- A session without a connection keeps what its programs say until 4 MB are full. Then those without a terminal wait, as they
  would for a slow client. Those with one never do: the newest 256 KB of each terminal are kept, and the client hears how much is
  lost. With at most 8 terminals this takes at most 6 MB for each session and 192 MB for each user.
- A session that compresses takes 88 KB more for each program that writes something, at most 704 KB. That is wiped when the program ends, and when the client goes or another comes.
- What a program without a client says is in the memory of its session only, and is wiped there when the terminal ends. The two
  buffers through which all of a session's data goes, sent or not, keep the newest 4 MB until something else takes their place
  or the session ends.
- A client can leave its session on purpose, and any later login of the same account can list the sessions and take one over, also
  while somebody is in it (protocol.md 8.8). A key whose line restricts it gets only to sessions that it has begun itself, under
  the same options; every other key and the password get to all. The helper decides that. Then the new login's process hands its
  connection to that of the session, over a channel between the two, and ends. The session stays what it was: the account, the
  groups, the restrictions and PAM's session of the login that began it. PAM's session of the new login is closed at once.
- A session tells the helper how many terminals it has and of what size. A lie about that shows up in the lists of its own account
  and nowhere else.
- A client that has logged in with a password, or a key that may do everything, can register a key over that connection (auth.md
  A6). It has to sign for it. The line goes to the end of the first file of `AuthorizedKeysFile`, by a process of the account.
  A file or directory that is a link, or to which others may write, is left alone, and the client hears which it is. The comment
  of the line begins with `bssh-new:` until somebody logs in with the key, and with `bssh-key:` from then on. Only then
  the account is closed to passwords under `until-key`. The log has both moments. A key that is written into the file in any
  other way, by `ssh-copy-id` for example, closes it at once.
- The login process decides on the second factor, for both protocols and every first factor, whatever the helper has asked for before.
  It writes down that a code is used before anybody hears a yes, under a lock, so none is good twice: not at the same moment, not after a crash, and
  not after a restart. No process of the account can read the store.
- A session has the account's groups and, with PAM, those that a module adds, but never those of whoever started the server.
- Descriptors that a process does not need are closed. Passwords are wiped as soon as they have been checked.
- As root, the processes with keys in them lock their memory, so that nothing reaches the swap space, if the system allows it.
- When the server is stopped, sessions with a connection go on, and so does the signer, because those of SSH-2 need new keys now
  and then. But nobody can come back to a session that was there before: the new helper does not know it. Such a session ends when
  it loses its connection, and one that has none ends at once.

## 5. What is different from sshd

- Passwords stop working for an account that has a key in its `authorized_keys`, and never work for root, unless the settings
  say otherwise. The log says so; the client only sees a no. Until then a shell that was opened with a password begins with a
  few lines about how to add a key, and that it should be tried in a second window before this one is closed.
- A no to a password takes 2 to 2.5 seconds, and is the same for every name. Too many wrong passwords from one address, or for
  one name, and the next ones are not even checked for a while.
- With a second factor, a password and a code are asked for together, and the answer to whatever was wrong is the same. After a key the
  client hears that the key was right (partial success), as with `AuthenticationMethods publickey,keyboard-interactive`.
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

- `ResumeOverflow block` (protocol.md 8.6): a program with a terminal always goes on, and loses output that nobody fetches.
- Sessions that outlive a restart of the server.
- How often somebody else has failed to log in, in the greeting of bssh's own protocol.
- `Match`, `AllowUsers`, `AllowGroups`, `DenyUsers`, `Include`; PAM can restrict accounts (`pam_access`, `pam_succeed_if`).
- Remote forwarding (`-R`), forwarding of Unix sockets and the agent.
- Host names in `from=`, certificates, GSSAPI, host-based login, compression over SSH-2 (bssh's own protocol has it).
- A server for sftp of its own: for now OpenSSH's `sftp-server` has to be installed.
- Reloading the settings, a log level, syslog.
- Addresses from which somebody has logged in, and all counters, are forgotten at a restart.
- Windows and macOS. Everything that is only for Linux is in `server/os`; `server/rules` compiles for all of them.

## 7. Tests

| | |
| --- | --- |
| `./test.sh` | Includes the next nine, as an ordinary user on 127.0.0.1, with throwaway keys and a throwaway home. With `KEEP=1` a test leaves its directory in `/tmp`. |
| `server/tests/daily.py out/bssh-server` | What people do every day, with OpenSSH's tools. `--client out/bssh` takes our client as the `ssh` of all of them, with `--ssh2` without bssh's own protocol. |
| `server/tests/native.py out/bssh-server out/bssh out/nativedrive` | Sessions that outlive their connection: cuts at every step, a frozen connection, two clients with one session, crowds, limits, and processes that get killed. |
| `server/tests/attach.py out/bssh-server out/bssh out/nativedrive` | Terminals that nobody looks at, detaching, lists, attaching, who may have what, and two who want the same at the same time. |
| `server/tests/pack.py out/bssh-server out/bssh out/nativedrive` | Compressed output: every place that switches it, cuts in the middle of a piece, attaching, and that the bytes are the same with and without. |
| `server/tests/local.py out/bssh-server out/bssh out/nativedrive` | The same from a login on the server itself: with `ssh` and with `bssh`, one session in another, programs that are in no login, restricted keys, limits, and the socket. |
| `server/tests/register.py out/bssh-server out/bssh out/nativedrive` | Registering a key: who may, wrong proofs, files that are not as they should be, many at the same time, and `ssh-copy-id`. |
| `server/tests/factor.py out/bssh-server out/bssh out/nativedrive` | The second factor after a key: enrolment, codes that are used, wrong or typed at the same time, the policy, sessions, a damaged store, root's commands, and FIDO keys, played by a library. |
| `server/tests/liar.py out/bssh-server` | A net process that lies to the helper, the signer and the session, and a reserve process that does. Also: a process that cannot start says why. |
| `server/tests/attack.py out/bssh-server` | Clients that cut, damage, stall, flood and guess, and processes that get killed. Without a part's name it also runs `strangers` and `stuck`, which wait for time limits. |
| `server/tests/pam/run.sh` | PAM's questions, with wrong answers. |
| `server/tests/machine.py out/bssh-server` | As root: accounts, PAM, policies, what runs as whom, passwords, codes and output left in memory, the second factor after a password, a full disk, a wrong clock, a session that lies to the helper, sessions from a shell on the server for other accounts and root, who runs `xauth` and holds the port of a display, and `daily.py` again. In nine virtual machines without a network, a minute and a half. Needs `qemu-system-x86_64`, `busybox` and a kernel that you may read (`BSSH_TEST_KERNEL`). |
