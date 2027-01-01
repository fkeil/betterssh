# 2. The first connection

[Guide](README.md) · before: [Install](install.md) · next: [The list of hosts](hosts.md)

```
bssh anna@web1.example.com
```

That is all. **Whoever knows `ssh` knows `bssh`:** put `bssh` where you typed `ssh`, and the command means the same.

## Nothing to set up

bssh uses what `ssh` uses, and only reads it:

| | |
| --- | --- |
| Servers you know | `~/.ssh/known_hosts`. A server that `ssh` knows gives no question |
| Names and settings | `~/.ssh/config`: `Host`, `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump` and the rest |
| Keys | the ssh-agent, then your `IdentityFile` or the usual files in `~/.ssh` |
| The port | 22, or what the config or `-p` says |

A server that is new to you shows its fingerprint and asks, in the words of `ssh`:

```
The authenticity of host 'web1.example.com (203.0.113.20)' can't be established.
ED25519 key fingerprint is SHA256:...
This key is not known by any other names.
Are you sure you want to continue connecting (yes/no/[fingerprint])?
```

The answer goes to `~/.ssh/known_hosts`, so `ssh` knows the server afterwards too.

## The same commands

```
bssh web1                             user, port and key from ~/.ssh/config
bssh -p 2222 anna@web1 uptime         one command, with its exit status
bssh -i ~/.ssh/work anna@web1         another key
bssh -L 8080:localhost:80 web1        a forwarded port
bssh -J anna@bastion anna@db1         through a jump host
bssh -C anna@web1                     less traffic, on a slow line
bssh -v anna@web1                     says what it does
```

`bssh help` prints all of it. Options that bssh does not have (`-A`, `-R`, `-D` and some rarer ones) are refused by name, as in
`bssh: bssh does not support -A`: **if bssh cannot do what you ask, it says so and stops. It never quietly does something else.** The
table of all options is in [cli.md, section 3](../cli.md#3-options), and what counts of `~/.ssh/config` in
[section 4](../cli.md#4-ssh_config).

## Which kind of server it is

You type the same command for both kinds, and bssh finds out by itself:

| The server is | What you get |
| --- | --- |
| `bssh-server` | bssh's own protocol: the session outlives its connection, and you can leave it and come back ([chapter 5](coming-back.md)) |
| any other SSH server (OpenSSH, the one of Windows, a router) | ordinary SSH: everything works as with `ssh`, and a lost connection is the end, as with `ssh` |

To see which it is in a session: `Ctrl+]` `s`. The page says `Protocol  bssh` or `Protocol  SSH`, and what happens if the link drops.

## After a login with a password

bssh offers once to use a key from then on, before the shell begins. Enter means no, and `never` stops the question for this account.
[Chapter 9](keys-and-vaults.md) says what happens on `yes`.

## bssh in place of ssh

**For yourself**, typing `bssh` is enough. Nothing else has to change.

**For programs that call `ssh`:**

```
git config --global core.sshCommand bssh
rsync -e bssh -a site/ anna@web1:site/
scp -S bssh notes.txt anna@web1:
```

With a command, or when input or output is not a terminal, bssh shows nothing of its own: only the bytes of the remote program go to
stdout, and the exit status is the command's, or 255 if bssh itself failed.

**Under the name `ssh`.** An alias makes `ssh` mean bssh in your shell:

```
alias ssh='bssh --as-ssh'
```

A link or a copy of the program with the name `ssh`, in a directory that comes first on your `PATH`, does the same for every program.
Called like that, bssh has no commands of its own and no list of hosts: every word means what it means to `ssh`.

Before you do that, know what is not there: agent forwarding (`-A`), remote and dynamic forwarding (`-R`, `-D`), connection sharing
(`-M`, `-S`) and `ProxyCommand`. On the command line bssh refuses them by name. Where only `~/.ssh/config` asks for a forwarding that is
not there, bssh connects without it and says so in one line; a `ProxyCommand` that applies to the host always stops it, because
connecting directly would take another way than you set up. bssh never puts itself into the place of the system's `ssh`. That is your
choice.

## bssh-server in place of sshd

First run it beside `sshd`, on port 2222, as [chapter 1](install.md#the-server) says, and use it for a while. When you want it on
port 22:

1. **Keep a way back in.** Be logged in over port 2222 while you do this, or have the console of the machine. A session with a
   connection goes on when the service is restarted.
2. Give the server both ports. In `/etc/bssh/server.conf`:

   ```
   Port 22
   Port 2222
   ```

3. Check the settings, stop `sshd`, and restart the server:

   ```
   sudo /usr/local/sbin/bssh-server -t
   sudo systemctl disable --now ssh        # Debian and Ubuntu. Elsewhere the service is called sshd
   sudo systemctl restart bssh
   ```

   On a system that starts `sshd` through a socket (newer Ubuntu), `ssh.socket` has to be stopped the same way.
4. From another terminal: `bssh anna@web1.example.com`, without `-p`. Nothing asks about the host key, because it is the one that
   `sshd` had. If that does not work, you are still logged in: take `Port 22` out of the file, restart the server, and
   `sudo systemctl enable --now ssh` brings `sshd` back.
5. Later, take `Port 2222` out again if you do not want it.

The host keys are the same, so no client sees a change on port 22, and plain `ssh` logs in as before. What you should know before:

- **Passwords.** One is good only until the account has a key, and never for root, unless the settings say otherwise (`PasswordLogin`,
  `PasswordLoginPrivileged`).
- **An unknown line in the settings is an error**, and the server does not start. It never ignores a setting that was meant to protect
  something.
- **Not there yet:** `Match`, `AllowUsers` and `AllowGroups` (PAM can restrict accounts), remote forwarding, agent forwarding, and a
  reload of the settings. [server.md, section 6](../server.md#6-not-there-yet) has the list.
- **A restart** leaves every session alone that has a connection at that moment. Sessions that nobody is connected to end, with
  their programs.

[server.md](../server.md) has every setting, and [section 5](../server.md#5-what-is-different-from-sshd) all that is different from
`sshd`.

---

[Guide](README.md) · before: [Install](install.md) · next: [The list of hosts](hosts.md)
