/* Link-only stand-ins for MSVC/libgcc startup pieces this Linux host lacks. Not for real builds. */
typedef void (*ctor)(void);
ctor __CTOR_LIST__[2] = {(ctor)-1, 0};
ctor __DTOR_LIST__[2] = {(ctor)-1, 0};
int _fltused = 0x9875;
__asm__(".globl __chkstk\n.globl ___chkstk_ms\n__chkstk:\n___chkstk_ms:\n"
        "push %rcx\npush %rax\ncmp $0x1000,%rax\nlea 24(%rsp),%rcx\njb 2f\n"
        "1: sub $0x1000,%rcx\norq $0,(%rcx)\nsub $0x1000,%rax\ncmp $0x1000,%rax\nja 1b\n"
        "2: sub %rax,%rcx\norq $0,(%rcx)\npop %rax\npop %rcx\nret\n");
