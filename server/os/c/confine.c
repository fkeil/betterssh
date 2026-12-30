/* What a process that deals with strangers may still ask of the kernel. */
#include "os.h"
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>

#if defined(__x86_64__)
#define MACHINE AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define MACHINE AUDIT_ARCH_AARCH64
#else
#error "Which system call numbers does this machine have?"
#endif

#define FIELD(f) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, f))
/* The lower half comes first on both machines. */
#define ARG(i) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args) + 8 * (i))
#define SAY(what) BPF_STMT(BPF_RET | BPF_K, (what))
#define ALLOW(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1), SAY(SECCOMP_RET_ALLOW)
#define DENY(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1), SAY(SECCOMP_RET_ERRNO | EACCES)
/* Memory, but never memory that can be executed. */
#define ALLOW_PLAIN(name)                                                                                                   \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 4), ARG(2),                                                          \
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1), SAY(SECCOMP_RET_KILL_PROCESS), SAY(SECCOMP_RET_ALLOW)

static const struct sock_filter rules[] = {
    FIELD(arch),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MACHINE, 1, 0),
    SAY(SECCOMP_RET_KILL_PROCESS),
    FIELD(nr),
    ALLOW(read), ALLOW(write), ALLOW(readv), ALLOW(writev), ALLOW(recvmsg), ALLOW(sendmsg), ALLOW(ppoll), ALLOW(close),
    ALLOW(shutdown), ALLOW(pread64),
    ALLOW(brk), ALLOW(munmap), ALLOW(mremap), ALLOW(madvise), ALLOW(futex), ALLOW_PLAIN(mmap), ALLOW_PLAIN(mprotect),
    ALLOW(clock_gettime), ALLOW(gettimeofday), ALLOW(getrandom), ALLOW(getpid), ALLOW(gettid),
    ALLOW(rt_sigreturn), ALLOW(rt_sigprocmask), ALLOW(exit), ALLOW(exit_group),
    /* A library that looks for a file gets a no and goes on. */
    DENY(openat), DENY(newfstatat), DENY(fstat), DENY(faccessat), DENY(readlinkat), DENY(prctl), DENY(sysinfo), DENY(ioctl),
#if defined(__x86_64__)
    ALLOW(poll), ALLOW(time), DENY(open), DENY(stat), DENY(access), DENY(readlink),
#endif
    SAY(SECCOMP_RET_KILL_PROCESS),
};
/* No new files, processes or privileges, and only the system calls above; `fds` is how many descriptors poll may take. */
int32_t bssh_os_confine(uint32_t fds) {
    struct rlimit none = {0, 0}, files = {fds, fds};
    struct sock_fprog all = {.len = sizeof rules / sizeof rules[0], .filter = (struct sock_filter *)rules};
    /* If the log is a file, it gets no more lines from here on. That must not end the process. */
    signal(SIGXFSZ, SIG_IGN);
    if (setrlimit(RLIMIT_FSIZE, &none) != 0 || setrlimit(RLIMIT_NPROC, &none) != 0) return 0;
    if (fds > 0 && setrlimit(RLIMIT_NOFILE, &files) != 0) return 0;
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &all) == 0;
}
