#!/usr/bin/env python3
"""The tests of the client with bssh.exe in the Windows VM: client/windows/run.py SCRIPT [PATTERN]

SCRIPT is one of client/*.py, or own.py beside this file. The servers and the network between are the same as on Linux. The VM must run
(/srv/vm/bin/start) and have the program (FAR_EXE, or C:/b/out/bssh-x64.exe); the programs in out/ are taken as they are."""
import contextlib, os, pathlib, socket, subprocess, sys

here = pathlib.Path(__file__).resolve().parent
VM = "/srv/vm/bin"
PARTS = "System.Net.Sockets System.Net.Primitives System.Net.NetworkInformation System.Collections System.Collections.Concurrent System.Linq System.Text.Json System.Text.Encoding.Extensions System.Threading System.Threading.Thread " \
    "System.Console System.IO.FileSystem.AccessControl System.Security.AccessControl System.Security.Principal.Windows Microsoft.Win32.Primitives System.Memory System.IO.Pipes System.Runtime System.Runtime.InteropServices"

with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
there = f"C:/far-{port}.cs"
# Everything that this run writes there, and nothing else, so that it can go away at the end.
home = f"C:/Users/bssh/AppData/Local/Temp/bssh-far-{port}"
subprocess.run([f"{VM}/push", here / "far.cs", there], check=True)
far = subprocess.Popen([f"{VM}/ssh", "-L", f"127.0.0.1:{port}:127.0.0.1:{port}", f"Add-Type -Path {there} -ReferencedAssemblies {PARTS.replace(' ', ',')}; Remove-Item {there}; [Far]::Serve({port})"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
try:
    if far.stdout.readline().strip() != b"ready":
        sys.exit("the VM is not ready")
    script = here / sys.argv[1] if (here / sys.argv[1]).exists() else here.parent / sys.argv[1]
    env = {**os.environ, "BSSH_PROGRAM": str(here / "far.py"), "FAR_PORT": str(port), "FAR_THERE": home, "BUILT": "yes"}
    code = subprocess.run([sys.executable, script, *sys.argv[2:]], env=env).returncode
finally:
    with contextlib.suppress(OSError):
        far.stdin.close()
    print(far.stdout.read().decode(errors="replace"), end="")
    far.wait(10)
    subprocess.run([f"{VM}/ssh", f"Remove-Item -Recurse -Force -ErrorAction Ignore {home}"], timeout=60)
sys.exit(code)
