# 8. The remote desktop of a host

[Guide](README.md) · before: [Forwarded ports and graphical programs](forwarding.md) · next: [Keys and vaults](keys-and-vaults.md)

New in 0.4.0. A host that has a remote desktop (RDP: a Windows that allows it, or `xrdp` on Linux) can show it on your computer,
through the connection that bssh has anyway. There is no port to remember and no second command, and the desktop does not have to be
open to the network: the SSH port is enough.

```
Ctrl+] r                              in a session: the desktop of this host
bssh desktop anna@web1                the desktop of that host, and nothing else
Ctrl+K                                in the list of hosts: the desktop of the chosen host
```

It is what `bssh -L 3390:127.0.0.1:3389 anna@web1` and a viewer started by hand do, without the two steps.

## In a session

bssh finds out by itself whether the host has a desktop: once, after the shell has begun, it asks at port 3389 of the host, as `-L`
would. If one answers, the panel has a line `Desktop  Ctrl+] r`, and the page about the session says so too. If none answers, bssh says
nothing at all.

![The panel names the desktop, Ctrl+] r opens it, and bssh says what it did](../images/desktop.gif)

`Ctrl+]` `r` opens it, and bssh says what it did:

```
[The desktop of web1 is at 127.0.0.1:26610 on this computer until the viewer or this session ends. sdl-freerdp3 is started. Log in there as deploy.]
```

While it is open, the panel has the port in that line:

![While the desktop is open: the message of bssh, and the port in the panel](../images/desktop.png)

The desktop itself is in the window of the viewer, which these pictures do not have: the machine that makes them has no screen, and a
small program with the name of a viewer stands for the viewer there. You type the password **in the viewer**. bssh never has it, never
passes one on, and stores nothing about the desktop.

- Pressing the key again while the viewer is open says so, and starts no second one.
- When the viewer ends, the way to the desktop is closed. When the session ends, it is closed as well, and the viewer loses its
  connection.
- `bssh desktop HOST` ends when the viewer does, or with Ctrl+C. Without a desktop on the host it says why, and ends with status 255.

## The viewer

| Your computer | What bssh starts |
| --- | --- |
| Windows | `mstsc`, the Remote Desktop Connection that Windows has |
| Linux | the first of `sdl-freerdp3`, `sdl-freerdp`, `xfreerdp3`, `xfreerdp` that is on your `PATH` |
| no viewer found | none. bssh says the address, for any viewer that you start yourself |

On Linux, install FreeRDP. On Debian 13 the package `freerdp3-sdl` has `sdl-freerdp3` and `freerdp3-x11` has `xfreerdp3`; on Debian 12,
`freerdp2-x11` has `xfreerdp`. On other systems look for the package that has one of these four programs.

From a session the viewer has no terminal, so `sdl-freerdp`, which asks for the password in a window, is tried first. `xfreerdp` asks
in the terminal, and gets one only with `bssh desktop HOST`. If a viewer ends at once, run `bssh desktop HOST` to see what it says.

## What is shared, and what is not

bssh listens at a port of `127.0.0.1` on your computer, and only there: nobody else in the network gets to it. The port is between
20000 and 29999 and is the same for a host every time.

With FreeRDP, no drives, printers, cards or sound are shared, and **no clipboard unless you say so**:

```
bssh --desktop-clipboard desktop anna@web1        for one call
```

or for a host, in `hosts.toml`:

```toml
[host.web1]
address = "web1.example.com"
desktop_clipboard = true
```

The viewer takes the certificate of the desktop the first time and refuses another one later, as bssh does with the key of a host.

**On Windows** bssh gives `mstsc` the address and nothing else. So the name of the account is not filled in (bssh says which one it
logged in as), and what the viewer shares is what its own options say: "Show Options", "Local Resources". As Windows comes, that is the
clipboard, the printers and smart cards. To share nothing, switch it off there once and save that as the default.
[Why](../cli.md#18-the-remote-desktop-of-a-host)

## Settings

In `hosts.toml`, in the entry of a host, or in front of the first entry for all hosts:

| Line | Meaning |
| --- | --- |
| `desktop = false` | bssh does not ask by itself whether there is a desktop. The key and `bssh desktop` still work |
| `desktop_port = 3390` | the port of the desktop on the host, if it is not 3389 |
| `desktop_clipboard = true` | one clipboard for your computer and the desktop (FreeRDP) |

bssh's question is a forwarded connection like any other. Where no desktop listens, an OpenSSH server notes a line in its log at every
login of a person (`connect_to 127.0.0.1 port 3389: failed.`); a bssh server notes nothing. `desktop = false` in front of the first
entry stops the question for all hosts.

## A Debian host with a desktop: xrdp and Xfce

A server usually has no desktop. This gives one to a Debian host (tried on Debian 13), reachable **only through SSH**: `xrdp` listens at
`127.0.0.1` and nowhere else, so no new port is open to the network.

On the host, as root:

1. Install the desktop and the server for it:

   ```
   sudo apt install xrdp xorgxrdp xfce4 xfce4-terminal dbus-x11
   sudo adduser xrdp ssl-cert
   ```

2. Make `xrdp` listen at `127.0.0.1` only. In `/etc/xrdp/xrdp.ini`, in the part `[Globals]`, change the line `port=3389` to:

   ```
   port=tcp://127.0.0.1:3389
   ```

3. Restart it, and look where it listens:

   ```
   sudo systemctl restart xrdp-sesman xrdp
   ss -ltn 'sport = :3389'
   ```

   The line has to say `127.0.0.1:3389`, not `0.0.0.0:3389` or `*:3389`.

4. If the host has more than one desktop installed, say which one your account gets:

   ```
   echo xfce4-session > ~/.xsession
   ```

Then, from your computer:

```
bssh desktop anna@web1.example.com
```

and log in, in the viewer, with the account and password of the host. The SSH server there has to allow forwarding, which it does
unless somebody switched it off (`AllowTcpForwarding`).

These steps were run on a Debian 13 container: a login to its `xrdp` showed the Xfce desktop, `bssh` found it and reached it through
the connection, and port 3389 was closed to the network. A whole login through `bssh` with `mstsc` or FreeRDP has not been tried yet.
If the window of the viewer stays black, the account is often logged in at the screen of the host at the same time: log out there.
`sudo journalctl -u xrdp -u xrdp-sesman` says what `xrdp` thinks.

## A Windows host

Windows has the desktop built in, in the editions that can be reached this way (Settings, System, Remote Desktop). bssh gets to it
through the SSH server of Windows, which has to be installed and running on that host. With the desktop only reached through SSH, the
firewall of that host can keep port 3389 closed to the network.

## When there is none

| bssh says | |
| --- | --- |
| `No remote desktop answers on web1: nothing listens at port 3389 there.` | none is installed, it does not run, or it has another port (`desktop_port`) |
| that the server forwards nothing, in the server's words | `AllowTcpForwarding no`, or `restrict` or `no-port-forwarding` at your key |
| the address, and that it found no viewer | install FreeRDP, or give the address to a viewer of your choice |

A desktop that listens only at another address of the host than `127.0.0.1` is not found.

## Limits

Tried on Linux and on Windows with something that answers like a desktop, and on Windows with the real `mstsc`, which got through
bssh's way to it. **Not tried yet: a whole login to a real desktop through bssh, a real FreeRDP, and macOS.** Sound, video and a second monitor are the
viewer's business; bssh carries bytes. Over a bssh server the desktop survives a short loss of the connection only as far as the viewer
connects again by itself.

Everything about it: [cli.md, section 18](../cli.md#18-the-remote-desktop-of-a-host).

---

[Guide](README.md) · before: [Forwarded ports and graphical programs](forwarding.md) · next: [Keys and vaults](keys-and-vaults.md)
