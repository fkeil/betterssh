# The BetterSSH guide

How to use `bssh` and `bssh-server`, from the first download to the things you do once a year. Each chapter is short and stands alone.
The [reference](#the-reference) has every option and every rule; this guide has what you need to get on.

![The list of hosts: open it, move, search, test a host, look at the keys](../images/hosts.gif)

## Chapters

| | |
| --- | --- |
| 1. [Install](install.md) | Linux, Windows on Intel/AMD and on Arm, and the server |
| 2. [The first connection](first-connection.md) | `bssh user@server`, what it takes over from `ssh`, and how to use it in place of `ssh` and `sshd` |
| 3. [The list of hosts](hosts.md) | `bssh` alone: find a host, connect, add and change hosts |
| 4. [In a session](session.md) | `Ctrl+]` and its keys, the two pages, what the window's title says |
| 5. [Lost connections, leaving and coming back](coming-back.md) | what happens when the network goes, `Ctrl+]` `d`, `bssh sessions`, `bssh attach` |
| 6. [Jump hosts](jump-hosts.md) | servers behind a bastion |
| 7. [Forwarded ports and graphical programs](forwarding.md) | `-L`, and X11 with `-X` |
| 8. [The remote desktop of a host](desktop.md) | `Ctrl+]` `r` and `bssh desktop`, and how to give a Debian host a desktop |
| 9. [Keys and vaults](keys-and-vaults.md) | a key instead of the password, and keys and passwords in Vaultwarden, Infisical, Keeper and KeePass |
| 10. [A second factor](second-factor.md) | codes from an app, for users and for the administrator |
| 11. [The panel and the themes](panel-and-themes.md) | the state of the link beside the shell, and other colours |
| 12. [Updates](updating.md) | how bssh keeps itself new, and how to stop that |
| 13. [When something does not work](troubleshooting.md) | what bssh says, what it means, and what to do |

## In one minute

```
bssh                                  the list of your hosts
bssh user@server                      a shell, as with ssh
bssh -J user@bastion user@inside      through a jump host
bssh sessions user@server             what still runs there
bssh attach user@server               back into it
bssh desktop user@server              its remote desktop in a viewer here
```

In a session, `Ctrl+]` and then a key is for bssh:

| Keys | |
| --- | --- |
| `Ctrl+]` `d` | leave the session running on the server |
| `Ctrl+]` `p` | the panel beside the shell, and away again |
| `Ctrl+]` `s` | a page about the session |
| `Ctrl+]` `t` | the colour themes |
| `Ctrl+]` `r` | the remote desktop of the host |
| `Ctrl+]` `?` | all keys |

## The names in this guide

The people and servers in the examples and pictures do not exist: `anna` at her `laptop`, the account `deploy`, and the servers
`web1.example.com`, `bastion.example.com` and `db1`. The pictures are real screens of the real programs in a small virtual machine;
[docs/images/make.py](../images/make.py) makes them again.

## The reference

| | |
| --- | --- |
| [cli.md](../cli.md) | every command, option and screen of `bssh` |
| [install.md](../install.md) | installing, removing, updating, and whom you trust with an update |
| [server.md](../server.md) | `bssh-server`: installing, every setting, what is different from `sshd` |
| [vaults.md](../vaults.md) | how bssh talks to each vault, and what each of them can see |
| [auth.md](../auth.md) | passwords, keys and the second factor on the server |
| [protocol.md](../protocol.md) | the protocol between `bssh` and `bssh-server` |
| [platforms.md](../platforms.md) | what was tested where |

To work on BetterSSH itself: [CONTRIBUTING.md](../../CONTRIBUTING.md). A security hole: [SECURITY.md](../../SECURITY.md), privately.
