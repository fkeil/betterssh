# Better SSH: install, update, remove

## 1. Install

Nobody needs administrator rights for this. bssh goes into the home of the user who starts the command, and only that user has it then.

**Windows.** Unpack the whole zip, and double-click `install.cmd` in the new folder. At the end it says what it has done. Open a new terminal, and type `bssh`.
The same in a terminal: `.\bssh.exe install`. The unpacked folder is not needed any more afterwards.

**Linux.** Unpack the package, and enter `./bssh install` in its folder. (`install.sh` in there is something else: it installs the *server*, for an administrator.)

| | Windows | Linux |
| --- | --- | --- |
| All files | `%LOCALAPPDATA%\Programs\bssh` | `~/.local/share/bssh` |
| What the PATH leads to | `%LOCALAPPDATA%\Programs\bssh\bin` | `~/.local/bin/bssh` |
| The PATH | The installer adds `bin` to the user's own PATH, once. Everything else in it stays letter by letter | bssh changes no file of the shell. If `~/.local/bin` is not on the PATH, it says so and shows the line that puts it there |
| The list of apps | Settings, Apps, Installed apps: "bssh (Better SSH)" | |

- `bssh install` again, with the same or another version, takes the place of the one before. An older version does that, too, and bssh says that it is older.
- If the PATH comes to another `bssh` first, bssh says where that one is. This is so for everybody who has put a folder with bssh on the PATH by hand before: take that folder off.
- If there is a `~/.local/bin/bssh` that `bssh install` has not put there, nothing happens but a message.
- On macOS the code is that of Linux. Nobody has tried it yet.

**What Windows may ask.** bssh has no certificate for signing programs, which costs money every year. So Windows does not know who made it. A file that came with
a browser has a mark that says so, and with this mark

- Windows may say "Windows protected your PC" (SmartScreen) or "The publisher could not be verified" when you start `install.cmd`. Behind "More info" it shows "Unknown publisher" and the button "Run anyway". Do that only
  if you have the zip from the releases of this project.
- Smart App Control, which only some new computers have switched on, may refuse bssh completely. bssh does nothing about that.

The installed files do not have the mark, because `bssh install` writes them itself. So Windows does not ask at each start. Its virus scanner looks at them like at any other file.

## 2. Remove

`bssh uninstall`, or on Windows also "Uninstall" in the list of installed apps. It removes the directory above, the link, the entry on the PATH and that in the list of apps.

**These stay:** your settings (`~/.config/bssh`, `%APPDATA%\bssh`: hosts.toml, vaults.toml and others), what bssh has noted (`~/.cache/bssh`, `%LOCALAPPDATA%\bssh`), everything in `.ssh`,
and the logins of vaults in the keychain. Before you remove bssh, `bssh vault remove` takes the login of a vault out of the keychain.

On Windows a program that runs cannot be deleted. The files of a bssh that is still running go within a minute after it has ended. If it runs longer, a directory `bssh-removed` stays, which can be deleted by hand.

## 3. Update

```
bssh update --check      is there a newer one?
bssh update              gets and installs it
```

The exit status is 0 if this is the newest or the new one is installed now, 1 if there is a newer one that was not installed, and 255 if something went wrong.

**By itself.** When a person uses bssh at a terminal, for a shell on a server or with the list of hosts, it looks for a new version, at most once in 24 hours. Another process does this in the background, with less
right to the processor, after the login. No login and no session waits for it, and nothing of it appears in a session. Without a network nothing happens. The new version counts from the next start, which says one line:
`bssh is now 0.2.0`. What went wrong the last time is in `bssh update --check`.

To change that, write one line into `settings.toml` beside hosts.toml (`~/.config/bssh/settings.toml`, `%APPDATA%\bssh\settings.toml`):

| | |
| --- | --- |
| `update = "auto"` | Looks and installs. The same as without the line |
| `update = "ask"` | Looks, and says at the next start that there is a new one. `bssh update` installs it |
| `update = "off"` | Never looks |

The environment variable `BSSH_UPDATE` with one of these words counts before the file. Anything that bssh does not understand there means off. `bssh update` by hand always works.

**Only a bssh that `bssh install` has installed replaces itself.** One that you have built, one from the package of a distribution, or one that you have copied somewhere stays as it is: it never looks by itself, and `bssh update` only
tells of the new version. bssh-server is never updated this way. That is for the administrator of the server.

**How one takes the place of the other.** Each version has a directory of its own in `versions`, with everything that belongs to it. One link says which one counts: on Linux `~/.local/bin/bssh`, on Windows `bin`, which is a
junction. The new directory is made beside the old one, its bssh has to run there and say its number, and only then the link changes, in one step. So a crash, a full disk or a computer that goes off leaves a bssh that works, at any moment.
Only one bssh at a time does this, and others say so or leave it. A session that is open goes on with its own version, also with its own `bssh-ksm`. The old directory goes when the new version has started once and nobody runs the old one any more.

## 4. Whom you trust

The releases are those of the project on GitHub. HTTPS alone does not make them safe: whoever has the account there could put other files into them, and with them the checksums beside.
So each release has a list, `bssh-release.txt`, with an Ed25519 signature on it. The public key is inside bssh. The private one is with the maker of the releases, and never on GitHub.

The list says the version, the date, and for each kind of computer the name, the size and the SHA-256 of the package. bssh checks in this order:

1. The list is not longer than 64 KiB, and one of the two keys in bssh has signed it. Before that nothing in it is read.
2. The version is newer than the installed one, and not older than the newest that this computer has ever seen in a signed list.
3. The package has exactly the size and the SHA-256 of the list. Before that nothing in it is read. More than 128 MiB is not even asked for.
4. The package has only plain file names in it, without directories, and its lengths fit. It is a simple list with the files behind it, uncompressed, because a program for zip files would be more to attack.
5. The new program runs, and says the version of the list.

| Somebody who has | can | cannot |
| --- | --- | --- |
| the network between you and GitHub | keep you from getting an update; see that you get one, and how big it is | change anything, or read which file it is: that is all inside of TLS |
| the account of the project on GitHub, or GitHub itself | the same, and show an old list | give you a program that was not signed, or put an older version into the place of a newer one |
| an old list with its signature | nothing if you had that version or a newer one. If you have an even older one, you get the version of that list, which was real once | |
| **the private key** | **give a program to everybody with bssh** | |
| your account on your computer | everything, as before | |

**Keeping you on an old version** ("freeze") is what bssh cannot see: a list that says "0.2.0 is the newest" looks the same whether that is true or a year old. That is why `bssh update` always shows the date of the last release. The date helps only a person:
a program could refuse a list that is too old only if there was a new signature every few weeks, also without a new version, and the key would have to be used all the time. We decided against that.

**The very first download** has no bssh that could check it. Get it from the releases page of the project.

**What GitHub learns.** Each look is one HTTPS request to `github.com`, and one to `release-assets.githubusercontent.com` (or `objects.githubusercontent.com`, as in earlier years), to which GitHub sends everybody for the file itself. An update is two more, for the package. bssh asks no other server, whatever it is told.
GitHub sees your address on the network, the time, which file it is (so with an update also the kind of computer), and the word `bssh` for the program. There is no number of the version, no name, no cookie and no token in it. Whoever does not want that writes `update = "off"`.

bssh uses the certificates that the system trusts, and no proxy. In a network that only lets a proxy out, the update does not work.

## 5. For the maker of the releases

**The key, once.** Keep it on a computer or a stick of yours, not in the repository, and with a copy somewhere safe. Without the key no installed bssh ever gets an update again, and whoever else has it can give everybody a program.

```
openssl genpkey -algorithm ed25519 -aes256 -out bssh-release-key.pem      asks for a password for the file
release/make.sh --public bssh-release-key.pem                             prints the public key
```

The public key goes into `KEYS` in `client/update/keys.blood`, and into a commit. As long as `KEYS` is empty, bssh never looks for updates and says why. There is no test key in it that somebody could forget: the tests have a program of their own.

**Each release:**

1. `release/version.sh 0.2.0`, and commit. It writes the number to every place that has it.
2. `./test.sh`
3. `./release.sh` and `windows/release.sh`. Both have to be built from this same commit.
4. `release/make.sh bssh-release-key.pem`. It checks that every bssh in the packages has this number, this commit and this public key, makes the packages and the list, signs the list, and puts everything into `out/release-0.2.0`. It uploads nothing.
5. On GitHub: a new release as a **draft**, with the tag `v0.2.0` on this commit and every file of that directory. Then publish it as the latest release, not as a pre-release. The tag has to have this form, because bssh asks for `releases/download/v0.2.0/…`.

A release that turns out to be bad is not taken back: every bssh that has seen its number refuses an older one. Make a new one with a higher number.

**Another key.** Put the new public key into the second place of `KEYS`, and sign one more release with the old key. Everybody who gets that release knows both. Sign the next ones with the new key, and take the old one out some releases later. Whoever has skipped all releases with both keys
has to install by hand. If the old key is in the wrong hands, this does not help: then everybody has to install by hand, and has to be told.

## 6. Tests

`client/update.py` runs all of this against a place for releases of its own: forged, cut and old lists, servers that send us elsewhere, a full disk, a kill at every step, two at once. `client/windows/update.py` does the same in the Windows VM,
with the PATH in all its forms. Both use `bssh-tried` (`client/tried.blood`), which is bssh with another place, another key and another part of the registry. A bssh that people get has no way to be told another place or key, and the tests and `release/make.sh` look for that.
