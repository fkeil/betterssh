# 3. The list of hosts

[Guide](README.md) · before: [The first connection](first-connection.md) · next: [In a session](session.md)

```
bssh
```

Without arguments, in a terminal, bssh shows your hosts. Choose one with the arrows, press Enter, and you are in a shell there. When
the session ends, the list is back.

![The list of hosts, with the chosen host's details beside it](../images/hosts.png)

## Where the hosts come from

Nothing has to be typed in first. The list shows, each host once:

| From | What | Does the list change it? |
| --- | --- | --- |
| bssh's own `hosts.toml` | the hosts that you add here, with groups and tags | yes |
| `~/.ssh/config` | the names of its `Host` lines, without patterns | never |
| `~/.ssh/known_hosts` | the servers you have logged in to, where the names are not hashed | never |

Your own hosts come first, in their groups; then `+ Add host`; then those of `~/.ssh/config`, and those of `known_hosts`. In each part
the host that you used last is on top, and the one you used last of all is the chosen one when the list opens.

For the chosen host the list shows the user, the address and port, the way through jump hosts, the keys that are there, whether the server
spoke bssh's protocol the last time, and its fingerprints. All of this is read from your files. **The list never connects by itself.**

## Finding, testing, connecting

![Opening the list, moving, searching for "db", testing the host, the help](../images/hosts.gif)

Typing searches: by name, address, user, group or tag, and every word has to fit. That is why the commands are Ctrl keys.

| Key | What it does |
| --- | --- |
| letters | search |
| `Up` `Down` `PgUp` `PgDn` `Home` `End`, the wheel | choose |
| `Enter`, a double click | connect |
| `Ctrl+O` | connect to a typed `host`, `user@host` or `ssh://user@host:port` |
| `Ctrl+T` | test whether the chosen host answers: its name is looked up, and one connection is opened and closed, with its time |
| `Ctrl+G` | ask the chosen server for the sessions that it keeps for you, and go into one ([chapter 5](coming-back.md)) |
| `Ctrl+K` | the remote desktop of the chosen host in a viewer ([chapter 8](desktop.md)) |
| `Ctrl+A` `Ctrl+E` `Ctrl+R` | add, change, remove a host |
| `Tab` | the vaults, and back ([chapter 9](keys-and-vaults.md)) |
| `Ctrl+Y` | the colour themes ([chapter 11](panel-and-themes.md)) |
| `Ctrl+L` | read the files again |
| `Ctrl+U` `Ctrl+W` | empty the search, take its last word away |
| `?` | all keys |
| `Esc` | empty the search, then quit. `Ctrl+Q` and `Ctrl+C` quit at once |

Every key in the last line can be clicked, and so can `+ Add host`. To copy text out of the list, select it with Shift held, as in every
program that uses the mouse.

![The keys of the list, as "?" shows them](../images/list-keys.png)

## Adding and changing a host

`Ctrl+A` opens a form; `Ctrl+E` opens it for the chosen host. Tab goes from field to field, Enter saves, Esc cancels.

![The form for a new host](../images/form.png)

| Field | |
| --- | --- |
| Name | what you call the host. `bssh NAME` works with it afterwards, too |
| Address | its name or address in the network. It may stay empty if the name is the address |
| User, Port | as for `ssh`. Empty means the usual: what `~/.ssh/config` says for that host, or your own name and port 22 |
| Jump host | `[user@]host[:port]`, several with commas: the way through ([chapter 6](jump-hosts.md)) |
| Group, Tags | to sort and to search by |
| X11 | whether graphical programs of that host show their windows here ([chapter 7](forwarding.md)) |

`Ctrl+R` removes the chosen host from `hosts.toml`, after a question. Hosts from `~/.ssh/config` and `known_hosts` cannot be changed or
removed here: those files are only read.

The hosts are in a small file that you can also write by hand: `~/.config/bssh/hosts.toml`, on Windows `%APPDATA%\bssh\hosts.toml`.

```toml
version = 1

[host.web1]
address = "web1.example.com"
user = "deploy"
group = "prod"
tags = ["eu", "web"]

[host.db1]
address = "10.0.4.12"
user = "anna"
jump = "anna@bastion.example.com"
group = "prod"
```

What this file states wins over `~/.ssh/config`, which fills in the rest. It must be your own file, and nobody else may be able to
write to it, or bssh does not use it. It never holds a secret. All its lines: [vaults.md, section 9](../vaults.md#9-host-list-hoststoml).

## Sessions that go on

With a server that keeps sessions, the list shows the keys for it beside the host. After you left a session running (`Ctrl+]` `d`), the
host says `session left`, and `Ctrl+G` asks the server what is still there:

![The sessions that a server keeps, asked for from the list](../images/list-sessions.png)

Enter goes into the chosen one.

## Good to know

- The list leaves the terminal as it found it and starts `bssh` for the host as a program of its own. After an error, the message stays
  on the screen until you press Enter.
- With a key pressed a moment too late, you are in the shell already. None of the list's keys does harm there; `Ctrl+G`, for example,
  only rings the bell.
- Colours follow the terminal: 24 bits, 256 or 16 colours, or none with `NO_COLOR`. On a light ground that the list does not see by
  itself, `BSSH_THEME=light` says it.
- Called as `ssh`, without a terminal, or with arguments, there is no list: `bssh user@server` is `ssh user@server`.

Everything about the list: [cli.md, section 13](../cli.md#13-the-list-of-hosts).

---

[Guide](README.md) · before: [The first connection](first-connection.md) · next: [In a session](session.md)
