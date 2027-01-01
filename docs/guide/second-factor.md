# 10. A second factor

[Guide](README.md) · before: [Keys and vaults](keys-and-vaults.md) · next: [The panel and the themes](panel-and-themes.md)

A `bssh-server` can ask for a code besides the password or key: six digits from an authenticator app on the phone or from a password
manager, or a recovery code. It is off until the administrator of the server turns it on, for all accounts or only for some.

## For you, at the login

bssh asks for the code, and says which host asks:

```
(anna@web1) Verification code:
```

What you type is not shown. A wrong code, or one that was used before, is said, and bssh asks again. After a password the server never
tells whether the password or the code was wrong, so bssh asks for both again.

A program cannot type a code. With `BatchMode=yes` or without a terminal, bssh asks nothing and ends with a message; the administrator
can exempt the account of a program.

## Setting it up

```
bssh mfa setup anna@web1
```

<img src="../images/second-factor.png" width="620" alt="A QR code in the terminal, for the app on the phone. The secret in this picture belongs to nobody.">

1. The first time, bssh asks for an **enrolment code**. The administrator of the server makes it for you (below); it is good for 24
   hours. Without it nobody could set up a second factor for your account, and neither could a thief who has your password.
2. bssh shows a QR code for the app, the same as an address, and the secret in groups of four for typing. bssh draws the QR code
   itself, so the secret goes to no other program.
3. It asks for the first code that the app shows. Only a right one makes the second factor count.
4. It shows ten **recovery codes**, once. Enter goes on; the name of a new file writes them there, for you only. Keep them where the
   phone is not.

The page is on the terminal's other screen, so nothing of it stays in the scrollback. The QR code needs a window of about 25 rows.

| Command | |
| --- | --- |
| `bssh mfa status anna@web1` | one line, such as `anna@web1: set up, 8 recovery codes left` |
| `bssh mfa setup anna@web1` | sets one up, or puts another app in the place of the one there is |
| `bssh mfa codes anna@web1` | ten new recovery codes. The old ones are worth nothing then |
| `bssh mfa remove anna@web1` | takes it away, after a question. Not where the server requires one |

A change needs a code of the last ten minutes; if the login had none, bssh logs in once more with a code and goes on.

**If the phone is lost,** a recovery code gets you in, and `bssh mfa setup` puts a new app in the place of the old one. If the recovery
codes are lost as well, only the administrator can help.

**With plain `ssh`** the server asks for the code as well, in words of its own. To set one up that way, log in, give the enrolment
code when the server asks for it, and read the rest there. There is no QR code then.

## For the administrator

On the server, as root. `install.sh` has made the directory for it already.

1. Allow it. In `/etc/bssh/server.conf`:

   ```
   Mfa available
   ```

   and restart the service: `sudo systemctl restart bssh`. Sessions with a connection go on.

2. Make an enrolment code for an account, and give it to that person:

   ```
   sudo bssh-server mfa ticket anna
   ```

3. When all who need it have one, require it:

   ```
   Mfa required
   Mfa off user=backup
   ```

   The second line exempts the account of a program, which cannot type codes. `user=NAME` and `group=NAME` work with every `Mfa` line.

| Command | |
| --- | --- |
| `bssh-server mfa status` | who has what |
| `bssh-server mfa ticket anna` | an enrolment code for anna, good for 24 hours |
| `bssh-server mfa unlock anna` | after too many wrong codes |
| `bssh-server mfa reset anna` | forgets anna's second factor; then a new enrolment code |

Keep in mind:

- **The clock of the server has to be right.** If it is not, codes are refused, and only recovery codes work.
- **Have a way in that does not lead through this server.** If the store of the second factors is missing or damaged, nobody gets in for
  whom it is not off.
- A backup of the store (`/var/lib/bssh/mfa`) has the secrets in it: whoever reads it can make everybody's codes.
- `MfaAfter password` asks for a code only after a password, not after a key. `MfaMaxAge` makes a session ask again when somebody comes
  back to it after that time.
- A FIDO security key that has asked for a PIN or a finger counts as both factors.

All of it: [server.md, section 3.1](../server.md#31-a-second-factor) for the server, [cli.md, section 12](../cli.md#12-a-second-factor)
for the client, and [auth.md](../auth.md) for the rules behind both.

---

[Guide](README.md) · before: [Keys and vaults](keys-and-vaults.md) · next: [The panel and the themes](panel-and-themes.md)
