//! What keeps secrets inside this process: nothing of it lands in a core dump or in a report about a crash, no variable of whoever started it
//! changes what it does, and memory is wiped when it is given back.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The end, at once and without a word. Rust's own `abort` tells Windows of a crash in a way that no handler can stop, and then a program of
/// Windows gets a picture of the memory.
fn gone() -> ! {
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn TerminateProcess(process: isize, code: u32) -> i32;
            fn GetCurrentProcess() -> isize;
        }
        TerminateProcess(GetCurrentProcess(), 3);
        loop {}
    }
    #[cfg(unix)]
    unsafe {
        libc::_exit(3)
    }
}
/// What memory there is. Whoever gets none ends here: Rust would call its `abort`.
fn some(p: *mut u8) -> *mut u8 {
    if p.is_null() { gone() } else { p }
}

/// Every block is wiped before it goes back. The SDK copies keys, tokens and records into ordinary strings and wipes none of them, and so do the
/// JSON and HTTP libraries. What they leave on the stack is not reached by this.
pub struct Wiping;

fn wipe(p: *mut u8, n: usize) {
    unsafe {
        std::ptr::write_bytes(p, 0, n);
        // The compiler must not take the writing for useless because nobody reads it.
        std::arch::asm!("/* {0} */", in(reg) p, options(nostack, preserves_flags));
    }
}

unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        some(unsafe { System.alloc(l) })
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        some(unsafe { System.alloc_zeroed(l) })
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        wipe(p, l.size());
        unsafe { System.dealloc(p, l) }
    }
    /// The system's own would leave the old block as it is when it moves.
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        unsafe {
            let to = some(System.alloc(Layout::from_size_align_unchecked(size, l.align())));
            std::ptr::copy_nonoverlapping(p, to, l.size().min(size));
            self.dealloc(p, l);
            to
        }
    }
}

/// First of all, before anything is read.
pub fn begin() {
    no_dumps();
    // The SDK listens to KSM_CONFIG, KSM_TOKEN, KSM_HOSTNAME, KSM_SKIP_VERIFY and others, and the libraries below it to variables for proxies and
    // certificates. bssh starts this program without any of them. This is for everybody else.
    let all: Vec<_> = std::env::vars_os().map(|(name, _)| name).collect();
    for name in all {
        // Windows finds its own libraries with these.
        if !(cfg!(windows) && ["SYSTEMROOT", "WINDIR", "SYSTEMDRIVE"].iter().any(|x| name.eq_ignore_ascii_case(x))) {
            unsafe { std::env::remove_var(name) }
        }
    }
    // What a crash says could have a part of an answer in it. The first one of a thread is caught, and `internal` is the answer then. If there is
    // another one, that was while the first one was cleaned up, and Rust would call its `abort` next.
    std::panic::set_hook(Box::new(|_| {
        if PANICS.try_with(|n| n.replace(n.get() + 1)).unwrap_or(1) > 0 {
            gone();
        }
    }));
}
thread_local! {
    static PANICS: Cell<u32> = const { Cell::new(0) };
}

#[cfg(unix)]
fn no_dumps() {
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            // bssh starts it without its name (client/os/os.c), so the system calls it `3`.
            libc::prctl(libc::PR_SET_NAME, c"bssh-ksm".as_ptr(), 0, 0, 0);
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
    }
}
#[cfg(windows)]
fn no_dumps() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetErrorMode(mode: u32) -> u32;
        fn SetUnhandledExceptionFilter(f: extern "system" fn(*mut core::ffi::c_void) -> i32) -> *mut core::ffi::c_void;
        fn WerSetFlags(flags: u32) -> i32;
    }
    unsafe extern "C" {
        fn _set_abort_behavior(flags: u32, mask: u32) -> u32;
    }
    /// Without this Windows writes a report with a picture of the memory.
    extern "system" fn end(_: *mut core::ffi::c_void) -> i32 {
        gone()
    }
    unsafe {
        // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        SetErrorMode(0x8003);
        SetUnhandledExceptionFilter(end);
        // The same for `abort` of the C libraries: neither _WRITE_ABORT_MSG nor _CALL_REPORTFAULT.
        _set_abort_behavior(0, 3);
        // What Windows itself notices, such as a damaged stack, goes past all of this. WER_FAULT_REPORTING_FLAG_NOHEAP keeps at least most of the
        // memory out of what it writes then.
        WerSetFlags(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Second;
    impl Drop for Second {
        fn drop(&mut self) {
            panic!("the second one")
        }
    }
    extern "C" fn across() {
        panic!("no panic may leave this")
    }
    /// Only for the test below, which starts it in a process of its own.
    #[test]
    #[ignore]
    fn dies() {
        let how = std::env::var("BSSH_KSM_DIES").unwrap_or_default();
        begin();
        match how.as_str() {
            "caught" => drop(std::panic::catch_unwind(|| panic!("the first one"))),
            "twice" => {
                let _second = Second;
                panic!("the first one")
            }
            "across" => across(),
            "memory" => drop(vec![1u8; isize::MAX as usize - 4096]),
            #[cfg(windows)]
            "c" => {
                unsafe extern "C" {
                    fn abort() -> !;
                }
                unsafe { abort() }
            }
            _ => {}
        }
        std::process::exit(7);
    }
    /// Whatever happens the process ends by itself. On Windows anything else than this 3 means that a crash was reported.
    #[test]
    fn no_crash_is_told_to_anybody() {
        for (how, code) in [("caught", 7), ("twice", 3), ("across", 3), ("memory", 3), ("c", if cfg!(windows) { 3 } else { 7 })] {
            let mut p = std::process::Command::new(std::env::current_exe().unwrap());
            let out = p.args(["--ignored", "--exact", "--nocapture", "quiet::tests::dies"]).env("BSSH_KSM_DIES", how).output().unwrap();
            assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stderr).as_ref()), (Some(code), ""), "{how}");
        }
    }

    #[test]
    fn a_block_that_grows_keeps_what_is_in_it() {
        let mut v: Vec<u8> = Vec::with_capacity(3);
        for i in 0..100_000u32 {
            v.push(i as u8);
        }
        assert!(v.iter().enumerate().all(|(i, b)| *b == i as u8));
        v.truncate(10);
        v.shrink_to_fit();
        assert_eq!(v, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}
