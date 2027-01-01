# 12. Updates

[Guide](README.md) · before: [The panel and the themes](panel-and-themes.md) · next: [When something does not work](troubleshooting.md)

## The client keeps itself new

A bssh that `bssh install` has installed looks for a new version by itself, at most once in 24 hours, when a person uses it at a
terminal. It checks the signature of the release, installs it in the background, and uses it **from the next start on**. That start
says one line:

```
bssh is now 0.4.0
```

No login and no session waits for it, and nothing of it ever appears in a session. A session that is open goes on with its own
version. A script, a timer, `git` or `rsync` never look.

```
bssh update --check      is there a newer one?
bssh update              gets and installs it now
bssh -V                  the version that runs
```

`bssh update --check` also says what went wrong the last time, if something did.

## Changing that

One line in `settings.toml`, beside `hosts.toml`: `~/.config/bssh/settings.toml`, on Windows `%APPDATA%\bssh\settings.toml`.

| Line | |
| --- | --- |
| `update = "auto"` | looks and installs. The same as without the line |
| `update = "ask"` | looks, and says at the next start that there is a new one. `bssh update` installs it |
| `update = "off"` | never looks |

The environment variable `BSSH_UPDATE` with one of these words counts before the file. `bssh update` by hand always works.

## What is not updated this way

- **A bssh that you built yourself, copied somewhere, or got from a package of a distribution** stays as it is. It never looks by
  itself, and `bssh update` only tells of the new version. Run `./bssh install` from the unpacked package once, and it is an installed
  one.
- **`bssh-server`** is never updated this way. That is for the administrator of the server.

## Updating the server

Get the new package for Linux, and on the server, as root, put the new program in the place of the old one and restart the service:

```
tar xf bssh-linux-x86_64.tar.gz
sudo install -m 755 bssh-linux-x86_64/bssh-server /usr/local/sbin/
sudo /usr/local/sbin/bssh-server -t
sudo systemctl restart bssh
```

A restart leaves every session alone that has a connection at that moment. **Sessions without a connection end, with their programs**:
those of a laptop that sleeps, and those that somebody has left with `Ctrl+]` `d`. The log says how many. So tell the people who use
the server, or choose a quiet hour.

## Whom you trust

The releases are those of the project on GitHub, and each has a list of its files with an Ed25519 signature. The public key is inside
bssh; the private one is never on GitHub. bssh installs nothing that was not signed, and never an older version in the place of a
newer one. Each look is a few HTTPS requests to GitHub, with no name, no version number and no token in them.

bssh uses no proxy. In a network that only lets a proxy out, the update does not work, and you install a new version by hand as in
[chapter 1](install.md).

What is checked in which order, what GitHub learns, and how to check the very first download yourself:
[install.md, sections 3 and 4](../install.md#3-update).

---

[Guide](README.md) · before: [The panel and the themes](panel-and-themes.md) · next: [When something does not work](troubleshooting.md)
