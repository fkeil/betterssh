# 4. In a session

[Guide](README.md) · before: [The list of hosts](hosts.md) · next: [Lost connections, leaving and coming back](coming-back.md)

`bssh anna@web1` at a terminal is `ssh anna@web1`: the shell there has the whole window, and what it writes goes to your terminal as it
is. So copying, pasting, the mouse, the wheel, scrolling back, and programs that take the whole screen work as with `ssh`, and as your
terminal does them. bssh adds little, and stays out of the way.

![From the list into a shell on web1, some work, and out again with the session left running](../images/connect.gif)

## Ctrl+] and then a key

One key is bssh's own: `Ctrl+]`, anywhere in a line. The key after it says what you want.

| Keys | What they do |
| --- | --- |
| `Ctrl+]` `d` | leave the session running on the server, and come back later ([chapter 5](coming-back.md)) |
| `Ctrl+]` `s` | the page about the session: how to come back, the way there, latency |
| `Ctrl+]` `p` | the link in a panel beside the shell, and away again ([chapter 11](panel-and-themes.md)) |
| `Ctrl+]` `t` | the colour themes ([chapter 11](panel-and-themes.md)) |
| `Ctrl+]` `r` | the remote desktop of the host in a viewer here, if it has one ([chapter 8](desktop.md)) |
| `Ctrl+]` `?` | the page with all keys. `Ctrl+]` alone shows it after a moment |
| `Ctrl+]` `PgUp` or `Up` | with the panel open: scroll back |
| `Ctrl+]` `Ctrl+]` | one `Ctrl+]` for the program on the server |

`Ctrl+]` and any other key both go to the program on the server, which they were meant for then.

**You do not have to remember this.** The title of the window says it for as long as the session lasts:
`web1 - bssh (Ctrl+] ? for keys)`.

## The two pages

![The page with the keys, the page about the session, and back to the shell](../images/keys.gif)

`Ctrl+]` `?` shows the keys:

![The page with the keys of a session](../images/keys.png)

`Ctrl+]` `s` shows the session: how to leave it and how to come back, with the name of this session; the account, the host and the port;
the protocol; for how long you have been there; whether a second factor is set up; how many sessions the server keeps for you; and what
happens if the link drops.

![The page about the session](../images/page.png)

The pages are on the terminal's other screen, like an editor. Nothing of the shell is lost: after Esc it is there as it was, with its
scrollback, and what the server wrote meanwhile. On a page, `d`, `s`, `t`, `r` and `?` work without `Ctrl+]`; Esc, `q`, Enter and Space
close it. Nothing that you type on a page reaches the server.

## The keys of ssh work too

At the start of a line, after Enter:

| Keys | |
| --- | --- |
| `~` `.` | end the connection, also one that is frozen |
| `~` `d` | leave the session running. The first press says what will happen, the second does it |
| `~` `?` | lists them |
| `~` `~` | one `~` |

## What bssh says by itself

Nothing, as long as all is well. In the top row a line appears only when something happens: that the server has not answered for some
seconds, and that it answers again ([chapter 5](coming-back.md)). The title of the window says the same: `web1: no answer - bssh`.

## Keyboards where ] is hard to reach

**`Ctrl+5` is the same key.** On Linux the terminal sends the same byte for `Ctrl+5` and `Ctrl+]` (not on a French or a Czech keyboard,
whose 5 needs Shift). On Windows, bssh looks at the key itself: Ctrl with the key that has the `]` is `Ctrl+]`, also where the `]` needs
AltGr, and `Ctrl+5` works on every keyboard. The table for each layout is in
[cli.md, section 15](../cli.md#15-in-a-session-the-title-ctrl-its-two-pages-and-the-panel).

## If the output stands still

You probably pressed `Ctrl+S`, which makes the terminal on the server hold its output, as with `ssh`. **`Ctrl+Q` lets it go on.**
(On Windows, bssh asks for a terminal that never stops, so this does not happen there.)

## When none of this is there

Called as `ssh` or with `--as-ssh`, with a command, in a pipe or a script, bssh shows nothing of its own and takes no key for itself:
not a byte goes to the terminal that `ssh` would not write. `-e none` switches `Ctrl+]` and the `~` keys off.

Everything about it: [cli.md, section 15](../cli.md#15-in-a-session-the-title-ctrl-its-two-pages-and-the-panel).

---

[Guide](README.md) · before: [The list of hosts](hosts.md) · next: [Lost connections, leaving and coming back](coming-back.md)
