# 11. The panel and the themes

[Guide](README.md) · before: [A second factor](second-factor.md) · next: [Updates](updating.md)

## The panel beside the shell

`Ctrl+]` `p` puts a panel at the right of the shell, and takes it away again. The shell stays in use beside it. It is for a window that
stays open through a working day: the state of the link, how long its answers take, and what to type to leave and to come back are in
view without a key.

![The panel comes, stays while one works, and goes](../images/panel.gif)

![A shell with the panel beside it: state of the link, latency, jitter, and how to come back](../images/session.png)

| In the panel | |
| --- | --- |
| `Connected`, or `No answer` and for how long | the state of the link |
| the account, the host, the port, and `via` for each jump host | where you are, and the way there |
| `Latency`, `Jitter` | how long the last answer of the server took, and by how much the answers differ |
| `First hop` | through jump hosts: the time of the first server on the way |
| `Protocol` | `bssh` or `SSH` |
| `Here for`, `Shown`, `Typed` | time and bytes since you came into the session |
| `Desktop  Ctrl+] r` | the host has a remote desktop ([chapter 8](desktop.md)) |
| `If the link drops` | what happens then: `shell kept for 24 hours`, or `the session ends` |
| `Come back with` | the command that leads back into this session |

**It stays as you left it.** Whoever opened it has it in the next session too, on every host, until the same key closes it.

### Switching it on without the key

The first of these that says something counts:

| Where | |
| --- | --- |
| `bssh --panel anna@web1`, `bssh --no-panel anna@web1` | for this call. The word comes right after `bssh` |
| `panel = true` or `false` in the entry of a host in `hosts.toml` | for that host |
| `panel = true` or `false` in `hosts.toml` in front of the first entry | for all hosts |
| what you did last with `Ctrl+]` `p` | |

The panel needs a window of 90 columns and 8 rows. In a smaller one `Ctrl+]` `p` says so and names `Ctrl+]` `s`, which shows the same on a
page; the panel comes by itself when the window grows.

### What is different while it is open

Without the panel, bssh has no terminal of its own: what the server writes goes to your terminal as it is. With the panel, bssh draws
the shell itself, beside the panel. So scrolling back, selecting and copying are done by bssh meanwhile:

| | With the panel open |
| --- | --- |
| Scrolling back | the wheel; or `Ctrl+]` `PgUp`, then PgUp, PgDn and the arrows, and Esc or `q` to return |
| Selecting | drag with the left button: only the shell's part is selected, never the panel's text. A double click takes a word, a triple click a row |
| Copying | on release, what was selected is copied to the clipboard |
| Pasting | as always, with the keys of your terminal |
| Programs that use the mouse (`vim`, `htop`) | get it, as without the panel |
| The terminal's own selection | with Shift held |

Copying needs a terminal that lets programs set the clipboard: Windows Terminal, kitty, WezTerm, foot, iTerm2, Alacritty and others do;
GNOME Terminal and Konsole do not. There, select with Shift held, or close the panel for it. On Windows bssh writes into the clipboard
itself, and the right button pastes.

When the panel is closed or the session ends, the lines that scrolled away meanwhile are in your terminal's own scrollback, and the
screen is as the program left it.

With an ordinary SSH server, the panel asks the server every five seconds whether it is still there, so that it can say `Connected`
truthfully. What that costs on a line that pauses for long, and the rest of the details:
[cli.md, section 15.1](../cli.md#151-the-panel-beside-the-shell).

## Themes

A theme is a set of colours for what is bssh's own: the list of hosts, the pages of a session, and the panel. **Your shell keeps the
colours of your terminal**, and so does everything that a program on the server writes.

![Choosing a theme in the list: each one is shown at once](../images/themes.gif)

![The list of hosts in four themes: Tokyo Night, Gruvbox light, Dracula and Nord](../images/themes.png)

### Choosing one

| Where | How |
| --- | --- |
| in the list of hosts | `Ctrl+Y`. Up and Down show each theme on the list at once, Enter keeps one, Esc goes back to the one before |
| in a session | `Ctrl+]` `t`. With the panel open, the themes are offered in it; without, on a page of their own |
| on the command line | `bssh theme` lists them, `bssh theme nord` keeps one |

![The themes offered in the panel of a session](../images/themes-session.png)

A theme that is chosen in one place is the theme of the others.

| Name | |
| --- | --- |
| `default` | the look that bssh came with: text and ground are the terminal's own |
| `catppuccin` | Mocha on a dark terminal, Latte on a light one |
| `dracula` | |
| `nord` | |
| `gruvbox` | dark and light |
| `solarized` | dark and light |
| `tokyo-night` | Night and Light |
| `high-contrast` | black and white, dark and light |
| `none` | no colour at all: bold, faint and inverted only |

A theme with two sides shows the one for the ground of your terminal. To say the side yourself, name it with the theme:
`bssh theme solarized-light`, `gruvbox-dark`, `catppuccin-latte`, `tokyo-night-light`.

### For one host, or for one call

The first of these that names a theme counts:

1. `BSSH_THEME=nord bssh`, for that call.
2. `theme = "nord"` in `hosts.toml`: in the entry of a host for the sessions with that host, or in front of the first entry for all
   hosts and for the list.
3. What you chose last with the keys or with `bssh theme`.

So the production servers can look different from the rest: one line in each of their entries.

### Your own colours

A file `theme.toml` beside `hosts.toml` (`~/.config/bssh/theme.toml`) makes the theme `own`:

```toml
ground = "#101820"
text   = "#e0e6f0"
accent = "#ffcc00"

[light]
ground = "#fff8e8"
accent = "#7a3b00"
```

The other names that it can have, and everything else about themes: [cli.md, section 16](../cli.md#16-themes).

### With few colours

With 256 colours a theme uses the nearest of them. With 16 colours the terminal's own scheme is the theme already, and with `NO_COLOR`
there is none. A colour never says something alone: a word or a mark says it too.

---

[Guide](README.md) · before: [A second factor](second-factor.md) · next: [Updates](updating.md)
