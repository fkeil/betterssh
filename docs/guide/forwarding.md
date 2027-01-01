# 7. Forwarded ports and graphical programs

[Guide](README.md) · before: [Jump hosts](jump-hosts.md) · next: [The remote desktop of a host](desktop.md)

## A port of the server on your computer

```
bssh -L 8080:localhost:80 anna@web1
```

While this session lasts, `http://localhost:8080` on your computer is port 80 of `web1`, as the server itself reaches it. The form
is that of `ssh`: `-L [address:]port:host:hostport`, and several `-L` are fine.

```
bssh -L 5432:10.0.4.12:5432 anna@bastion      a database behind the server
bssh -N -L 8080:localhost:80 anna@web1        only the port, no shell
```

In `~/.ssh/config` the same is `LocalForward 8080 localhost:80`.

- **A lost connection does not break it** on a bssh server: connections through the forwarded port go on when the network is back,
  and nothing in them is lost or comes twice.
- With `-N` there is no shell to keep, so such a call outlives a lost connection only while a forwarded connection is open. Without
  one, bssh ends, as `ssh` does.
- `Ctrl+]` `d` asks first if a forwarded connection would end with it. `bssh attach -L ...` opens forwards anew when you come back.
- The server has to allow it: `AllowTcpForwarding`, and no `restrict` or `no-port-forwarding` at your key.

**Not there:** forwarding from the server to you (`-R`), a SOCKS proxy (`-D`), forwarding of socket files, and of the agent (`-A`). bssh
says so and stops if you ask for one.

For a remote desktop there is a shorter way than `-L`: [chapter 8](desktop.md).

## Graphical programs (X11)

```
$ bssh -X anna@web1
anna@web1:~$ xclock
```

A program that runs on the server shows its window on your computer. It works with a bssh server and with an ordinary one. On a bssh
server a short loss of the connection does not close the windows: they stand still and go on.

It is off by default, on both sides:

- **On the server**, the administrator writes `X11Forwarding yes` into the settings (`/etc/bssh/server.conf`; `sshd` has the same
  line), and the program `xauth` has to be installed there.
- **On your computer** you ask for it: `-X` for one call, `ForwardX11 yes` in `~/.ssh/config`, or `x11 = true` for a host in
  `hosts.toml` (the field `X11` in the form of the list).

### -X and -Y

| | What the programs of the server can do on your display |
| --- | --- |
| `-X`, untrusted | show windows and take what you type into them. Your X server keeps them away from the windows, the keys and the clipboard of your own programs |
| `-Y`, trusted | everything that your own programs can: **read every key that you type and everything on your screen, in all windows, and type for you** |

Use `-Y` only for a server that you trust as much as your own computer: its administrator, and whoever has broken into it, can do the
same.

**If there is no untrusted access, X11 stays off**, and bssh says why. It never takes the trusted one in its place. This happens on
many desktops with Wayland, whose X server cannot tell the two apart: there the choice is between `-Y`, with all that it means, and
nothing. The session goes on without X11 in any case.

Some systems ship `ForwardX11Trusted yes` for all hosts in their `ssh_config`. Then `-X` is the trusted one, as with `ssh`, and bssh
says so in one line. `x11 = true` in `hosts.toml` makes it the untrusted one again for that host.

### On Linux

You need an X display, which every desktop has (with Wayland, through Xwayland), and the program `xauth` on your computer.

### On Windows

Windows has no X server, and bssh brings none. Install one yourself, start it, and tell bssh where it takes connections before you
call it:

```
$env:DISPLAY = "127.0.0.1:0.0"        PowerShell
set DISPLAY=127.0.0.1:0.0             cmd
bssh -Y anna@web1
```

`-X` needs an `xauth` as well, which `XAuthLocation` names; `-Y` does without if the X server takes programs of your computer
without a cookie. Without `DISPLAY`, bssh says that X11 is off because it needs an X server on this computer, and goes on. This was
not tried with a real X server on Windows yet.

### When it does not work

bssh says one sentence that begins with `X11 is off:`, and the session goes on without. The usual reasons:

| | |
| --- | --- |
| the server's settings | `X11Forwarding yes` is missing there |
| your key's line in `authorized_keys` | it has `restrict` or `no-X11-forwarding` |
| no `xauth` | on the server, or on your computer |
| no `DISPLAY` here | you are not in a graphical session, or on Windows without an X server |
| no untrusted access | see above |

`Ctrl+]` `s` shows what the session has: a line `X11` with `untrusted`, `trusted` or `off`, and the reason.

After you leave a session (`Ctrl+]` `d`) or another client takes it over, its graphical programs lose their windows for good. Begin a
new session for them.

Everything about it, with what bssh checks and how fast it is: [cli.md, section 17](../cli.md#17-graphical-programs-x11).

---

[Guide](README.md) · before: [Jump hosts](jump-hosts.md) · next: [The remote desktop of a host](desktop.md)
