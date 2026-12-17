//! Otea platform layer: the only crate that names distributions, accounts and
//! system paths (NFR-1.11). Task 4 adds the platform traits and other targets.
#![forbid(unsafe_code)]

mod debian;

pub use debian::Debian;

/// Effective user id of this process, the owner `data_dir` must have.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Open flags that refuse a final symlink and never block on a FIFO, for
/// `OpenOptions::custom_flags` on files an attacker may swap.
pub fn no_follow_open_flags() -> i32 {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    // Both bits are small positive constants on Linux, so the cast never wraps.
    flags.bits() as i32
}
