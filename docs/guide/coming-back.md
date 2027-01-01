# 5. Lost connections, leaving and coming back

[Guide](README.md) · before: [In a session](session.md) · next: [Jump hosts](jump-hosts.md)

With a `bssh-server` at the other end, a session is not tied to one connection. It survives a network that goes away, and you can
leave it on purpose and pick it up later, also from another computer. With an ordinary SSH server a lost connection is the end, as with
`ssh`.

## When the network goes away

You do nothing. bssh connects again by itself, and nothing is lost or comes twice: not the output, not what you typed, not forwarded
connections.

![A session loses its connection, says so in the top row, and goes on by itself](../images/resume.gif)

- For a pause of less than three seconds nothing is shown at all.
- After that, the top row says for how long the server has not answered:

  ```
  bssh: no answer from web1 for 59 s. A key tries again now, and is kept. (Enter ~. gives up)
  ```

- **What you type meanwhile is kept** and sent when the connection is back. A key also brings the next try forward.
- When the server answers again, the row says so for four seconds and goes away.
- After suspend, or when your computer gets another address (from Wi-Fi to the phone, a VPN), bssh tries at once.
- `~` `.` at the start of a line gives up.

The programs on the server run on all the while. The server keeps a session without a connection for 24 hours, unless its administrator
has set another time (`ResumeTimeout`).

In scripts nothing is shown; the command only takes longer.

## Leaving on purpose

`Ctrl+]` `d` leaves the shell and everything in it running on the server. bssh says that the session goes on, and the command that
leads back to it:

![The list of hosts says that a session on web1 goes on without you](../images/left.png)

Closing the laptop does the same without a key: the session waits.

## Coming back

```
$ bssh sessions deploy@web1
SESSION  STARTED         LAST USED   TERMINAL
9c41d7   12 min ago      in use now  120x40
03be5a   3 h 5 min ago   48 min ago  80x24
$ bssh attach deploy@web1 03be5a
```

![What still runs on web1, and back into it](../images/attach.gif)

| Command | |
| --- | --- |
| `bssh sessions HOST` | lists the sessions that the server keeps for this login, the newest first |
| `bssh attach HOST` | goes into the only session, or into the one that you left last |
| `bssh attach HOST SESSION` | goes into that one. Any beginning of the name that fits only one session is enough |

Both take the options that lead to the server, like `-p`, `-l`, `-i` and `-J`, and `~/.ssh/config` counts as always.

What was on the screen comes back, with its history, so that scrolling back works. A full-screen program paints itself again.

- **From another computer** it is the same command. The name of a session opens nothing without the login.
- **If another client is in the session**, bssh asks whether to take it over. Without a `yes` it leaves the session alone.
- **If there are several** and it is not clear which one you mean, `bssh attach` prints the list and asks for a name. It does not guess.
- **From the list of hosts:** `Ctrl+G` shows the sessions of the chosen host, and Enter goes into one ([chapter 3](hosts.md#sessions-that-go-on)).

## On the server itself

After a login with any SSH program, plain `ssh` too, the same two commands work in the shell there, without a host:

```
bssh sessions
bssh attach
```

So a session that you began with bssh can be picked up from a computer that only has `ssh`, if `bssh` is installed on the server.

## How a session ends

- The shell or the program ends: `exit`, Ctrl+D.
- Nobody comes back within the time that the server keeps it.
- The server is restarted while the session has no connection. Sessions with a connection at that moment go on.
- On Windows: Ctrl-Break, or closing the window, ends bssh at once and the session with it. Leave with `Ctrl+]` `d` first to keep it.

## With an ordinary SSH server

There is nothing to come back to. `Ctrl+]` `d` says so, and how to end the session instead; `bssh sessions` and `bssh attach` say in one
sentence that this server cannot do it. A bssh server as a jump host in front of such a server still helps: see the
[next chapter](jump-hosts.md).

Everything about it: [cli.md, section 8](../cli.md#8-when-the-connection-is-lost) and
[section 10](../cli.md#10-coming-back-to-a-session).

---

[Guide](README.md) · before: [In a session](session.md) · next: [Jump hosts](jump-hosts.md)
