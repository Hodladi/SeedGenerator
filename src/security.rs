//! Process hardening.
//!
//! None of this makes a compromised machine safe. What it does is remove the
//! ways a *healthy* machine would otherwise leak a seed to persistent storage
//! without anyone asking it to: core dumps and swap.
//!
//! Each step reports whether it actually took effect, and the report is shown
//! to the user rather than silently assumed — a hardening step you believe in
//! but that never applied is worse than none at all.

/// Outcome of one hardening step.
pub struct Hardening {
    pub core_dumps_disabled: bool,
    pub memory_locked: bool,
    pub notes: Vec<String>,
}

#[cfg(unix)]
pub fn harden() -> Hardening {
    let mut notes = Vec::new();

    // 1. Disable core dumps.
    //
    // A panic or segfault would otherwise write the entire process image —
    // seed included — to disk, outside our control. We set both the soft and
    // hard limit to zero so nothing can raise it again later.
    let core_dumps_disabled = unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0
    };
    if !core_dumps_disabled {
        notes.push("could not disable core dumps; a crash could write memory to disk".into());
    }

    // 2. Lock memory so the kernel may not page it to swap.
    //
    // MCL_CURRENT|MCL_FUTURE covers allocations we have already made and
    // every one that follows. This commonly fails without privileges
    // (RLIMIT_MEMLOCK is small by default), which is exactly why we report
    // the result instead of assuming it worked.
    let memory_locked =
        unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 };
    if !memory_locked {
        notes.push(
            "could not lock memory; the OS may page secrets to swap. \
             Run on a machine with swap disabled, or from a live USB."
                .into(),
        );
    }

    Hardening {
        core_dumps_disabled,
        memory_locked,
        notes,
    }
}

#[cfg(not(unix))]
pub fn harden() -> Hardening {
    // Windows has no fork/core-dump model to disable here, and locking pages
    // requires SeLockMemoryPrivilege. Be honest about it rather than pretend.
    Hardening {
        core_dumps_disabled: false,
        memory_locked: false,
        notes: vec![
            "memory locking and crash-dump suppression are not applied on this platform; \
             disable the page file or use a live USB for high-value seeds."
                .into(),
        ],
    }
}

/// Wipe the screen and scrollback, then exit. Runs inside a signal handler,
/// so it may only use async-signal-safe calls: `write` and `_exit`.
///
/// `3J` clears scrollback, `2J` the visible screen — the same sequence the
/// normal exit path uses.
#[cfg(unix)]
extern "C" fn wipe_and_exit(sig: libc::c_int) {
    const WIPE: &[u8] =
        b"\x1b[3J\x1b[2J\x1b[H[seedgen] interrupted \xe2\x80\x94 screen and scrollback cleared\n";
    unsafe {
        libc::write(libc::STDOUT_FILENO, WIPE.as_ptr().cast(), WIPE.len());
        libc::_exit(128 + sig);
    }
}

/// Make interruption behave like the normal exit: screen wiped first.
///
/// Without this, Ctrl-C mid-flow leaves everything the program had printed —
/// dice rolls, a seed phrase, Shamir shares — sitting in the terminal and its
/// scrollback. The handler covers deliberate interruption (SIGINT/SIGTERM/
/// SIGHUP/SIGQUIT) and abnormal death (SIGABRT, which `panic = "abort"`
/// raises). Exiting from the SIGABRT handler also means macOS never gets to
/// write a crash report for it, which for this program is the preferred
/// trade: less diagnostics, no register snapshot on disk.
#[cfg(unix)]
pub fn install_interrupt_wipe() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = wipe_and_exit as extern "C" fn(libc::c_int) as usize;
        libc::sigemptyset(&mut action.sa_mask);
        for sig in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGABRT,
        ] {
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
}

#[cfg(not(unix))]
pub fn install_interrupt_wipe() {}

/// Advisory check: is anything obviously connecting this machine to a network?
///
/// This is a *reminder*, not a security boundary — an attacker controls the
/// answer. It exists to catch the honest mistake of running on the laptop you
/// forgot was on Wi-Fi.
#[cfg(unix)]
pub fn network_interfaces_up() -> Vec<String> {
    use std::ffi::CStr;

    let mut active = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return active;
        }
        let head = ifap;
        while !ifap.is_null() {
            let ifa = &*ifap;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let family = (*ifa.ifa_addr).sa_family as i32;
                let is_ip = family == libc::AF_INET || family == libc::AF_INET6;
                let is_up = ifa.ifa_flags & libc::IFF_UP as u32 != 0;
                let is_loopback = ifa.ifa_flags & libc::IFF_LOOPBACK as u32 != 0;
                if is_ip && is_up && !is_loopback && !active.contains(&name) {
                    active.push(name);
                }
            }
            ifap = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    active
}

#[cfg(not(unix))]
pub fn network_interfaces_up() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_reports_a_note_for_every_failed_step() {
        let h = harden();
        let expected_notes =
            usize::from(!h.core_dumps_disabled) + usize::from(!h.memory_locked);
        // On non-unix the two failures collapse into one combined note.
        assert!(h.notes.len() <= expected_notes.max(1));
        // Any step that failed must be explained, never silently dropped.
        if !h.core_dumps_disabled || !h.memory_locked {
            assert!(!h.notes.is_empty(), "failed hardening must be reported");
        }
    }

    #[test]
    fn interface_scan_excludes_loopback() {
        // Whatever the host looks like, "lo"/"lo0" must never be reported as
        // an active network connection.
        let up = network_interfaces_up();
        assert!(!up.iter().any(|n| n == "lo" || n == "lo0"));
    }
}
