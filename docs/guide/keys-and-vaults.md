# 9. Keys and vaults

[Guide](README.md) · before: [The remote desktop of a host](desktop.md) · next: [A second factor](second-factor.md)

bssh logs in with what `ssh` logs in with: your keys in `~/.ssh`, the ssh-agent, or a password. This chapter is about two things on top
of that: getting from a password to a key without work, and keeping keys and passwords in a vault instead of in files.

## A key instead of the password

After a login with a password, bssh offers once to use a key from then on, before the shell begins:

```
You logged in to anna@web1 with a password. A key is safer: nobody can guess it, and it never leaves you. Once the key has
worked, web1 takes no password for anna any more.
Use a key for anna@web1 from now on? (yes/no/never) [no] yes
Passphrase for the new key, or nothing for none:
The new key is in /home/anna/.ssh/id_ed25519_anna@web1.
Trying the key on a connection of its own.
The key works. From now on web1 takes no password for anna any more, only the key in /home/anna/.ssh/id_ed25519_anna@web1.
```

- Enter means no, and the shell begins as always. `never` stops the question for this account.
- bssh makes the key, puts its public half on the server over the connection that is there, and **tries it on a second connection before
  it relies on it**. If the key does not work, bssh takes it off the server again, and the password works as before.
- It works with a bssh server and with ordinary SSH servers.
- The sentence about the password is there only where it is true: a bssh server takes a password only until the account has a key,
  unless its administrator says otherwise.

At any time, also after a login with a key:

```
bssh key add anna@web1
```

A new key in a file is `~/.ssh/id_ed25519_USER@HOST`. bssh finds such files by their names and offers them first for that login; `ssh`
needs `-i` or an `IdentityFile` line for them. More: [cli.md, section 11](../cli.md#11-a-key-instead-of-the-password).

## Vaults

A vault keeps keys and passwords, so that they need not lie around as files. bssh knows four kinds:

| Vault | |
| --- | --- |
| **Vaultwarden** (the Bitwarden protocol) | read and write |
| **Infisical** | read and write |
| **Keeper** (its Secrets Manager) | read and write. Built with Keeper's own SDK, and not yet tried with the real service |
| **KeePass** files (KDBX 4) | only read, never changed |

### Register one

```
bssh vault add
```

It asks for the kind, a name of your choice, the address and the login, **tries the login and reading, and only then writes it down**, in
`vaults.toml` beside `hosts.toml`. The login of the vault itself goes into the keychain of your system if there is one and you want
that; otherwise you type it each time.

| Command | What it does |
| --- | --- |
| `bssh vault list` | shows the registered vaults |
| `bssh vault test [VAULT]` | tries certificate, login and reading |
| `bssh vault favourite VAULT` | the one that is offered first; `--none` for none |
| `bssh vault remove VAULT` | forgets it, and its login in the keychain. What is in the vault stays there |

### The page in the list of hosts

In the list (`bssh`), Tab shows the vaults: name and kind, and for the chosen one its address, where its login is kept, and which hosts
of the list have their key or their password there. The page reads only your own files; it asks no vault.

![The page of the vaults](../images/vaults.png)

| Key on that page | |
| --- | --- |
| `Enter`, `Ctrl+T` | test the chosen vault |
| `Ctrl+A` | add one |
| `Ctrl+R` | remove it, after a question |
| `f` | make it the favourite, or no longer |
| `Ctrl+G` | import keys: find the key files without a passphrase in `~/.ssh`, and move those that you choose |
| `Ctrl+E` | the entries of a KeePass file |
| `Tab`, `Esc` | back to the hosts |

### A new key goes into the vault

Once a vault is registered, the question after a login with a password goes on with `Where should it be kept?`, and offers your
vaults and a file in `~/.ssh`. A key that is made into a vault **is never on your disk**. bssh notes in `hosts.toml` where it is, for
this user, host and port, and takes it from there at the next login. For other logins no vault is asked.

If the vault cannot be reached at a login, bssh says so and goes on with your other keys and the password.

### Move the keys you have

```
bssh vault scan
```

lists the private keys without a passphrase in `~/.ssh` and puts those that you choose into a vault. A file is deleted only after its
key came back from the vault as it was, only after a typed `yes` for exactly this file, and never without a terminal. For one file:
`bssh vault save key FILE`.

```
bssh vault keygen                     a new key in a vault; prints its public half
```

### Passwords

Where a server takes no key, or you say no to one, bssh can keep the password in a vault and send it by itself the next time:

```
bssh vault save password --target anna@web1
```

`--target` says what it is for, and `--to VAULT` chooses the vault. A secret is never an argument: bssh asks for it without showing
it, or reads it from another program with `--stdin`.

**A saved password goes only to the user, address and port it was saved for, and only to a server with the host key that it had then.**
If the server has another key now, bssh shows both fingerprints and asks. With `BatchMode`, or without a terminal, it is not sent at all.

### KeePass files

bssh reads a KeePass file and never changes it. An entry is for a login if its field URL says so: `ssh://anna@web1`, or
`ssh://anna@web1:2222`. The password is in its own field; a key is an attachment, with its passphrase as the password of the entry.

```
bssh vault link VAULT
```

lists the entries that are for logins with ssh, and uses those that you choose from then on.

### Keeper

Keeper needs the program `bssh-ksm` beside `bssh`. It is in the packages. In Keeper you need an application in the Secrets Manager, a
shared folder that is shared with it with "Can Edit", and the one-time token of a new device; `bssh vault add` asks for the token.
[More](../cli.md#14-vaults)

## What a vault can see, and what bssh checks

[vaults.md](../vaults.md) has, for each vault, how bssh talks to it, what is encrypted where, and what the vault's server could read.
Every command and every case: [cli.md, section 14](../cli.md#14-vaults).

---

[Guide](README.md) · before: [The remote desktop of a host](desktop.md) · next: [A second factor](second-factor.md)
