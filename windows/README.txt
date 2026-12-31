bssh for Windows

bssh.exe is used like ssh:   bssh user@server
It reads the same files: .ssh\config, .ssh\known_hosts and the keys in .ssh in your user folder.
bssh alone, without a server, shows the list of your hosts: the arrows and Enter connect, ? shows the keys, Ctrl+Q quits.

To install it, without administrator rights:

1. Unpack the whole zip (right-click it, "Extract All..."). In the zip itself nothing works.
2. Double-click install.cmd in the new folder. It says at the end what it has done.
3. Open a new terminal, and enter:  bssh

It copies bssh to  %LOCALAPPDATA%\Programs\bssh  and puts it on your PATH. The unpacked folder is not needed afterwards.
If you have put an older bssh on your PATH by hand, take that folder off again. install.cmd tells you if there is one.

bssh is not signed with a certificate, so Windows may warn before install.cmd starts: "Windows protected your PC", and behind "More info" there is
"Run anyway". Do that only if this zip comes from the releases of the project: https://github.com/fkeil/betterssh/releases

An installed bssh looks once a day for a new version there, checks its signature, and installs it for the next start. To change that, write one line into
the file  %APPDATA%\bssh\settings.toml :   update = "ask"   or   update = "off"
By hand:  bssh update

To remove bssh: Settings, Apps, Installed apps, or  bssh uninstall . Your settings stay in  %APPDATA%\bssh  and  %LOCALAPPDATA%\bssh .

check.cmd tests bssh on this computer. It needs no server, and changes nothing. It writes bssh-check.txt.

A key file must belong to you alone. If bssh says "bad permissions", it also says which commands put that right.
For git:  git config --global core.sshCommand bssh

bssh-ksm.exe is there only for keys and passwords in Keeper: bssh.exe starts it when it needs Keeper, and nobody else has to.

bssh has the Apache License 2.0: see LICENSE and NOTICE. bssh.exe contains OpenSSL and other parts, see THIRD-PARTY.txt. vcruntime140.dll is from Microsoft.
What bssh-ksm.exe contains is in bssh-ksm-licences.txt.
