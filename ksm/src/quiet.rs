//! What keeps secrets inside this process: nothing of it lands in a core dump or in a report about a crash, no variable of whoever started it
//! changes what it does, and memory is wiped when it is given back.

use std::alloc::{GlobalAlloc, Layout, System};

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
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        wipe(p, l.size());
        unsafe { System.dealloc(p, l) }
    }
    /// The system's own would leave the old block as it is when it moves.
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        unsafe {
            let to = System.alloc(Layout::from_size_align_unchecked(size, l.align()));
            if !to.is_null() {
                std::ptr::copy_nonoverlapping(p, to, l.size().min(size));
                self.dealloc(p, l);
            }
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
    // What a crash says could have a part of an answer in it.
    std::panic::set_hook(Box::new(|_| {}));
}

#[cfg(unix)]
fn no_dumps() {
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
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
        fn TerminateProcess(process: isize, code: u32) -> i32;
        fn GetCurrentProcess() -> isize;
    }
    /// Without this Windows writes a report with a picture of the memory.
    extern "system" fn end(_: *mut core::ffi::c_void) -> i32 {
        unsafe { TerminateProcess(GetCurrentProcess(), 3) };
        1
    }
    unsafe {
        // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        SetErrorMode(0x8003);
        SetUnhandledExceptionFilter(end);
    }
}

#[cfg(test)]
mod tests {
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
