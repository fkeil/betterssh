# Better SSH: install, update, remove

## 1. Install

Nobody needs administrator rights for this. bssh goes into the home of the user who starts the command, and only that user has it then.

**Windows.** Unpack the whole zip, and double-click `install.cmd` in the new folder. At the end it says what it has done. Open a new terminal, and type `bssh`.
The same in a terminal: `.\bssh.exe install`. The unpacked folder is not needed any more afterwards.

**Linux.** Unpack the package, and enter `./bssh install` in its folder. (`install.sh` in there is something else: it installs the *server*, for an administrator.)

**Debian and Ubuntu** can have packages instead, for which an administrator is needed: section 1.1.

| | Windows | Linux |
| --- | --- | --- |
| All files | `%LOCALAPPDATA%\Programs\bssh` | `~/.local/share/bssh` |
| What the PATH leads to | `%LOCALAPPDATA%\Programs\bssh\bin` | `~/.local/bin/bssh` |
| The PATH | The installer adds `bin` to the user's own PATH, once. Everything else in it stays letter by letter | bssh changes no file of the shell. If `~/.local/bin` is not on the PATH, it says so and shows the line that puts it there |
| The list of apps | Settings, Apps, Installed apps: "bssh (Better SSH)" | |

- `bssh install` again, with the same or another version, takes the place of the one before. An older version does that, too, and bssh says that it is older.
- If the PATH comes to another `bssh` first, bssh says where that one is. This is so for everybody who has put a folder with bssh on the PATH by hand before: take that folder off.
- If there is a `~/.local/bin/bssh` that `bssh install` has not put there, nothing happens but a message. An update leaves it alone as well.
- **Others who can write to a directory on the way** (`~/.local`, `~/.local/bin`, `~/.local/share`) could put another program into the place of bssh. So `bssh install` stops there, says which directory it is, and shows the command that repairs it: `chmod go-w ~/.local/bin`.
  Directories that are missing are made so that only you can write to them, and only you can get into bssh's own.
- On macOS the code is that of Linux. Nobody has tried it yet.

**A group that can write there** is usual on Debian, Ubuntu and Fedora, and no danger: each user has a group of their own, and new directories belong to it (`drwxrwxr-x you you`). bssh says nothing about a group if all of this is so: it is your main group, it has your name, and
the lists of groups and users have nobody else in it. If somebody else is in it, bssh does not install. If bssh cannot know, because the group has another name, is not your main one, or the directory has a list of its own for who may do what (ACL), it installs, and says once which directory it is and how to close it.
On Windows it warns if the rules of such a directory name anybody but you, the system and the administrators.

**What Windows may ask.** bssh has no certificate for signing programs, which costs money every year. So Windows does not know who made it. A file that came with
a browser has a mark that says so, and with this mark

- Windows may say "Windows protected your PC" (SmartScreen) or "The publisher could not be verified" when you start `install.cmd`. Behind "More info" it shows "Unknown publisher" and the button "Run anyway". Do that only
  if you have the zip from the releases of this project.
- Smart App Control, which only some new computers have switched on, may refuse bssh completely. bssh does nothing about that.

The installed files do not have the mark, because `bssh install` writes them itself. So Windows does not ask at each start. Its virus scanner looks at them like at any other file.

### 1.1 The packages for Debian and Ubuntu

`sudo apt install ./bssh_amd64.deb` for the client, and `./bssh-server_amd64.deb` for the server. They have the programs of `bssh-linux-x86_64.tar.gz`, byte for byte, and run on Debian 12, Ubuntu 22.04 and newer. Tried on Debian 12 and 13, and on Ubuntu 22.04 and 24.04.

| | `bssh` | `bssh-server` |
| --- | --- | --- |
| The program | `/usr/lib/bssh/bssh`, with a link `/usr/bin/bssh`. `bssh-ksm` lies beside it, where bssh looks for it | `/usr/sbin/bssh-server` |
| Settings | those of each user | `/etc/bssh/server.conf` with port 2222, `/etc/pam.d/bssh` with the rules that Debian has for `sshd`. What you change there stays when a new package comes |
| What installing does | copies files, and nothing else | makes the account `bssh`, which owns nothing. It **starts nothing**, and does not make the server start with the computer. `sshd` is not touched |
| A new version | see section 3 | does not restart the server, because sessions without a connection would end. It says how to |
| Removing | the same as for any package | stops the server; whoever is connected can go on. `purge` takes the settings and the account as well. Second factors in `/var/lib/bssh` stay |
| Licences | `/usr/share/doc/bssh` | `/usr/share/doc/bssh-server` |

- `/usr/lib/bssh/packaged` is how bssh knows that it came with a package. `bssh install`, `uninstall` and `update` then change nothing, and say what to enter instead. Whoever makes a package for another system puts two lines of their own there.
- `avahi-ui-utils` has another program with the name `/usr/bin/bssh`. So the two packages exclude each other, and apt says that it would remove that one.
- There is no apt repository, so `apt upgrade` finds no new version. apt checks no signature of a file that you give it: section 4 says how to do that yourself.

### 1.2 winget

Nothing of bssh is in winget's list yet. The files for it are ready (section 5), and winget would do what a double click on `install.cmd` does: it unpacks the zip and starts `bssh.exe install` in it. So there is one way to install on Windows. An update that bssh
makes by itself is no surprise for winget, because the version in the list of installed apps follows it, and `winget upgrade` and `winget uninstall` work with such a bssh, too.

winget has another way for programs without an installer, `portable`: it copies the folder to a place of its own and makes a link to `bssh.exe`. bssh runs like that and finds its files. But it would be a second kind of installed bssh, which does not update itself. And where a user may not make such
links, which is usual in Windows, winget puts the whole folder on the PATH: then `install` and `check` in any terminal would start the two scripts in it.

Tried with winget 1.30 on Windows 11 for Intel and AMD, with files for the published 0.3.0 and 0.4.0: `winget validate`, install, `bssh update`, upgrade, list and uninstall. From a file on the disk winget starts a program only after Windows has asked whether it may run, which it does not do for one
out of its own list.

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

**By itself.** When a person uses bssh at a terminal, for a shell on a server or with the list of hosts, it looks for a new version, at most once in 24 hours. A person is where the keyboard and the messages are both a terminal, `BatchMode` is not set, and nobody called bssh `ssh`: a script or a timer never
looks, also not with `-tt`. Another process does this in the background, with less
right to the processor, after the login. No login and no session waits for it, and nothing of it appears in a session. Without a network nothing happens. The new version counts from the next start, which says one line:
`bssh is now 0.2.0`. What went wrong the last time is in `bssh update --check`.

To change that, write one line into `settings.toml` beside hosts.toml (`~/.config/bssh/settings.toml`, `%APPDATA%\bssh\settings.toml`):

| | |
| --- | --- |
| `update = "auto"` | Looks and installs. The same as without the line |
| `update = "ask"` | Looks, and says at the next start that there is a new one. `bssh update` installs it |
| `update = "off"` | Never looks |

The environment variable `BSSH_UPDATE` with one of these words counts before the file. Anything that bssh does not understand there means off. `bssh update` by hand always works.

**Only a bssh that `bssh install` has installed replaces itself.** One that you have built, one from a package of the system, or one that you have copied somewhere stays as it is: it never looks by itself, and `bssh update` only
tells of the new version and, for one from a package, how to get it. bssh-server is never updated this way. That is for the administrator of the server.

**How one takes the place of the other.** Each version has a directory of its own in `versions`, with everything that belongs to it. One link says which one counts: on Linux `~/.local/bin/bssh`, on Windows `bin`, which is a
junction. The new directory is made beside the old one, its bssh has to run there and say its number, and only then the link changes, in one step. So a crash, a full disk or a computer that goes off leaves a bssh that works, at any moment.
Only one bssh at a time does this, and others say so or leave it. It does not count as such while it waits for a server: a download that takes long keeps nobody from installing or removing bssh, and what has changed meanwhile counts. All of a download together may take 15 minutes, and the list 30 seconds. A session that is open goes on with its own version, also with its own `bssh-ksm`. The old directory goes when the new version has started once and nobody runs the old one any more.

## 4. Whom you trust

The releases are those of the project on GitHub. HTTPS alone does not make them safe: whoever has the account there could put other files into them, and with them the checksums beside.
So each release has a list, `bssh-release.txt`, with an Ed25519 signature on it. The public key is inside bssh. The private one is with the maker of the releases, and never on GitHub.

The list says the version, the date, and for each kind of computer the name, the size and the SHA-256 of the package. bssh checks in this order:

1. The list is not longer than 64 KiB, and one of the two keys in bssh has signed it. Before that nothing in it is read.
2. The version is newer than the installed one, and not older than the newest that this computer has ever seen in a signed list. Every signed list counts for that, also if you only looked, or if the update went wrong.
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

**The very first download** has no bssh that could check it. The signed list has a line for each archive and each `.deb` too, so you can do it yourself. Put `bssh-release.txt` of the same release beside the archive, and the public key of the project into the first line. It is `uguDLryzD6+Q/FjWh8LGOSTUfkZK/lK35C/wTtwJkDc=`:

```
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' 'uguDLryzD6+Q/FjWh8LGOSTUfkZK/lK35C/wTtwJkDc=' >key.pem
sed -n 's/^signature //p' bssh-release.txt | head -n 1 | base64 -d >signature
sed '1,/^$/d' bssh-release.txt >list
openssl pkeyutl -verify -rawin -pubin -inkey key.pem -in list -sigfile signature
grep " $(sha256sum <bssh-linux-x86_64.tar.gz | cut -d ' ' -f 1) bssh-linux-x86_64.tar.gz$" list
```

For one of the packages write its name instead, such as `bssh_amd64.deb`. It is good if you see **both** `Signature Verified Successfully` and a line that begins with `download`. This needs OpenSSL 3. The public key is in `client/update/keys.blood`. The check is worth as much as the place where you have the key from: whoever has the account of the project on GitHub could also show another key there.
So compare it with one that does not come from there now, such as the same line in a copy of the sources from an earlier time.

*On Windows* the signature cannot be checked with what Windows brings along: neither it nor PowerShell knows Ed25519. If you have Git for Windows, its "Git Bash" has these programs, and the commands are the same with `bssh-windows-x86_64.zip` or `bssh-windows-arm64.zip`. Without it, PowerShell can only compare the archive with the list:

```
Select-String -SimpleMatch (Get-FileHash bssh-windows-x86_64.zip).Hash bssh-release.txt
```

If a line that begins with `download` appears, the archive came whole and is the one that the list means. It does **not** say who wrote the list.

**What GitHub learns.** Each look is three HTTPS requests: `github.com` sends bssh from "the newest release" to the release with its number, this one sends it to `release-assets.githubusercontent.com` (or `objects.githubusercontent.com`, as in earlier years), and there is the list. An update is two more, for the package: one to `github.com`, and one to where that sends it.
bssh asks no other server, whatever it is told. The tests have servers that do the same. With the first release, 0.2.0, it was tried on GitHub itself: an update from an older bssh on Linux, and a look from Windows.
GitHub sees your address on the network, the time, which file it is (so with an update also the kind of computer), and the word `bssh` for the program. There is no number of the version, no name, no cookie and no token in it. Whoever does not want that writes `update = "off"`.

bssh uses the certificates that the system trusts, and no proxy. In a network that only lets a proxy out, the update does not work.

## 5. For the maker of the releases

**The key, once.** Keep it on a computer or a stick of yours, not in the repository, and with a copy somewhere safe. Without the key no installed bssh ever gets an update again, and whoever else has it can give everybody a program.

```
openssl genpkey -algorithm ed25519 | openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 1000000 -out bssh-release-key.pem
chmod 600 bssh-release-key.pem
release/make.sh --public bssh-release-key.pem
```

The first line asks for a password for the file. With the many rounds of `-iter`, whoever gets the file needs long for each guess (`genpkey -aes256` alone makes only 2048). The last line prints the public key.

The public key goes into `KEYS` in `client/update/keys.blood`, and into a commit. As long as `KEYS` is empty, bssh never looks for updates and says why. There is no test key in it that somebody could forget: the tests have a program of their own.

**Each release:**

1. `release/version.sh 0.2.0`, and commit. It writes the number to every place that has it.
2. `./test.sh`
3. `./release.sh` and `windows/release.sh`. Both have to be built from this same commit. `release.sh` needs `dpkg-deb` for the packages for Debian and Ubuntu, which `release/deb.sh` makes: the same programs, commit and dpkg give the same bytes.
   `release/deb_machine.py IMAGE...` tries them on whole systems: give it images for clouds of Debian and Ubuntu.
4. `release/make.sh bssh-release-key.pem`. It checks that every bssh in the packages has this number, this commit and this public key, makes the packages and the list, in which the archives for the first download are as well, signs the list, and puts everything into `out/release-0.2.0`. It uploads nothing. The two `.deb` files have to be made of the same programs, which it finds out by making them once more.
5. On GitHub: a new release as a **draft**, with the tag `v0.2.0` on this commit and every file of that directory. Then publish it as the latest release, not as a pre-release. The tag has to have this form, because bssh asks for `releases/download/v0.2.0/…`.
6. For winget, once bssh is in its list and this release is public: `release/make.sh` has put three files into `out/winget-0.2.0` (`release/winget.sh`, out of `release/winget`). They belong into a pull request for [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs), as
   `manifests/b/BetterSSH/bssh/0.2.0/`. Before that, in Windows: `winget validate --manifest DIRECTORY`, and with an administrator's `winget settings --enable LocalManifestFiles` also `winget install --manifest DIRECTORY`. The first pull request decides about the name `BetterSSH.bssh`, which cannot be changed easily afterwards.

A release that turns out to be bad is not taken back: every bssh that has seen its number refuses an older one. Make a new one with a higher number.

**Another key.** Put the new public key into the second place of `KEYS`, and sign one more release with the old key. Everybody who gets that release knows both. Sign the next ones with the new key, and take the old one out some releases later. Whoever has skipped all releases with both keys
has to install by hand. If the old key is in the wrong hands, this does not help: then everybody has to install by hand, and has to be told.

## 6. Tests

`client/update.py` runs all of this against a place for releases of its own: forged, cut and old lists, servers that send us elsewhere or take their time, a full disk, a kill at every step, two at once, directories that others can write to, sessions without a person, and the commands above for the first download. `client/windows/update.py` does the same in the Windows VM,
with the PATH in all its forms. `release/deb_test.py` looks into the packages for Debian and Ubuntu and installs, updates and removes them in a sandbox without root, and `release/deb_machine.py` does it on whole systems with systemd, `sshd` and logins. Both use `bssh-tried` (`client/tried.blood`), which is bssh with another place, another key and another part of the registry. A bssh that people get has no way to be told another place or key, and the tests and `release/make.sh` look for that.
