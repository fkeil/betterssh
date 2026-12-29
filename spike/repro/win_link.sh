#!/bin/bash
# Links out/win/*.ll into PE files on Linux, to show every import resolves. The result was never run.
# Needs `apt-get download mingw-w64-common mingw-w64-x86-64-dev`, unpacked with `dpkg-deb -x` into $1.
set -e; X=$1; cd "$(dirname "$0")/../out/win"
I=$X/usr/share/mingw-w64/include; L=$X/usr/x86_64-w64-mingw32/lib; M=--target=x86_64-w64-mingw32
clang $M -O2 -c ../../evp/evp.c -isystem "$I" -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include -o evp.obj
clang $M -O2 -c ../../repro/win_glue.c -o glue.obj
{ echo "LIBRARY libcrypto-3-x64.dll"; echo EXPORTS; nm -u evp.obj | grep -oE '(EVP|OSSL|OPENSSL|ERR|CRYPTO|RAND)_\w+'; } >libcrypto.def
lld-link /lib /def:libcrypto.def /out:libcrypto.lib /machine:x64
for n in server relay; do
  mkdir -p obj-$n
  printf '%s\n' $n.ll/*.ll | xargs -P 8 -I{} sh -c 'clang --target=x86_64-pc-windows-msvc -O2 -march=x86-64-v3 -Wno-override-module -c "$1" -o "$2/$(basename "$1" .ll).obj"' _ {} obj-$n
  lld-link /out:$n.exe /subsystem:console /machine:x64 /opt:ref $(sed -n 's/^\([0-9]\{4\}-[^ ]*\)\.ll .*/obj-'$n'\/\1.obj/p' $n.ll/MANIFEST.txt) \
    evp.obj glue.obj libcrypto.lib "$L"/crt2.o "$L"/lib{ucrt,mingw32,mingwex,kernel32,ws2_32,advapi32,bcrypt,user32,shell32,ntdll,synchronization,dbghelp}.a
  file $n.exe
done
