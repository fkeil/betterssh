# 6. Jump hosts

[Guide](README.md) · before: [Lost connections, leaving and coming back](coming-back.md) · next: [Forwarded ports and graphical programs](forwarding.md)

A server that can only be reached through another one, a bastion:

```
bssh -J anna@bastion.example.com anna@10.0.4.12
```

bssh logs in to the jump host, opens a way from there to the next server, and makes a complete second connection inside it. Several
jump hosts are separated by commas, up to eight:

```
bssh -J anna@bastion.example.com,anna@inner.example.com anna@10.0.4.12
```

## Write it down once

In `~/.ssh/config`, as for `ssh`:

```
Host db1
    HostName 10.0.4.12
    User anna
    ProxyJump anna@bastion.example.com
```

Or in the list of hosts: `Ctrl+A`, and the field `Jump host`. In `hosts.toml` that is the line `jump = "anna@bastion.example.com"`.
Then this is enough:

```
bssh db1
```

![A shell on db1, reached through a bastion; the panel names the way](../images/bastion.png)

The panel and the page about the session (`Ctrl+]` `s`) name every host on the way, and below `Latency`, which is the time of the whole
way, a line `First hop` has the time of the first server.

## What the jump host can see

**Only encrypted bytes.** Your key, password and code never go to it for the next server, and no shell is opened there.

- Every server on the way is checked against its own host key, under its own name. The key of the target is never taken from the jump
  host.
- Every question names the server that asks: `(anna@bastion.example.com) Verification code:`.
- A saved password is offered only to the server that it was saved for.
- The login at the jump host needs nothing but forwarding. For an account that is only there to pass people through, a key with these
  options in the `authorized_keys` of the jump host is enough:

  ```
  restrict,port-forwarding,permitopen="10.0.4.12:22" ssh-ed25519 AAAA... anna@laptop
  ```

## When the network drops

Each server on the way may be a bssh server or an ordinary SSH server:

| Jump host | Target | When the network drops |
| --- | --- | --- |
| bssh | bssh | the session goes on |
| bssh | ordinary | the session goes on: the way to the jump host comes back, and the target only sees a pause |
| ordinary | bssh | bssh logs in to the jump host again, and the session goes on |
| ordinary | ordinary | the session ends, as with `ssh` |

**So one bssh server as the jump host helps with every server behind it.** The page about the session says which row holds for the
session at hand.

In the third row the jump host may ask for a password or a code again. The question comes on a line of its own, names the server, and
waits until you have not typed for a second: what you were typing is for the program on the target and does not become the answer.

## Good to know

- Options on the command line belong to the target. Settings for a jump host come from `~/.ssh/config` or `hosts.toml`.
- `-J none`, or `ProxyJump none`, switches jumping off for one call.
- A `ProxyCommand` is not there. Where one applies to the host, bssh stops and says so; for the old form `ssh -W %h:%p HOST` it suggests
  `ProxyJump HOST`.
- If the jump host refuses to pass you on, the message says that it was the **jump host**, not the target.
- `bssh -W host:port jumphost` gives another program the plain way through, as `ssh -W` does.

Everything about it: [cli.md, section 6](../cli.md#6-jump-hosts).

---

[Guide](README.md) · before: [Lost connections, leaving and coming back](coming-back.md) · next: [Forwarded ports and graphical programs](forwarding.md)
