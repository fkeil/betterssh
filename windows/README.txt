bssh for Windows

bssh.exe is used like ssh:   bssh user@server
It reads the same files: .ssh\config, .ssh\known_hosts and the keys in .ssh in your user folder.
bssh alone, without a server, shows the list of your hosts: the arrows and Enter connect, ? shows the keys, Ctrl+Q quits.

To use it from every folder, without administrator rights:

1. Put this folder where it can stay, for example  C:\Users\YOU\bssh
   bssh.exe, bssh-ksm.exe and vcruntime140.dll have to stay together.
2. Open PowerShell in that folder (right-click in it, "Open in Terminal") and enter:

   Unblock-File .\*, .\check\*
   $p = [Environment]::GetEnvironmentVariable('Path', 'User')
   [Environment]::SetEnvironmentVariable('Path', "$p;$PWD", 'User')

3. Open a new Windows Terminal window and enter:  bssh -V

Without step 2 Windows may ask before it starts the program, because it came from the Internet and is not signed.
To remove bssh, delete the folder, and the folders  %LOCALAPPDATA%\bssh  and  %APPDATA%\bssh  if they are there.

check.cmd tests bssh on this computer. It needs no server, and changes nothing. It writes bssh-check.txt.

A key file must belong to you alone. If bssh says "bad permissions", it also says which commands put that right.
For git:  git config --global core.sshCommand bssh

bssh-ksm.exe is there only for keys and passwords in Keeper: bssh.exe starts it when it needs Keeper, and nobody else has to.

bssh.exe contains OpenSSL (Apache License 2.0). vcruntime140.dll is from Microsoft. What bssh-ksm.exe contains is in bssh-ksm-licences.txt.
