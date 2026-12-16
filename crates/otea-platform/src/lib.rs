//! Otea platform layer: the only crate that names distributions, accounts and
//! system paths (NFR-1.11). Task 4 adds the platform traits and other targets.
#![forbid(unsafe_code)]

mod debian;

pub use debian::Debian;

/// Effective user id of this process, the owner `data_dir` must have.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
