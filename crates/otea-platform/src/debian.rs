//! Debian 13, the first supported target.

use std::path::PathBuf;

use otea_core::config::PlatformDefaults;

/// Debian 13 platform.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Debian;

impl Debian {
    /// FHS defaults for configuration keys that hold system paths.
    pub fn defaults(&self) -> PlatformDefaults {
        PlatformDefaults {
            data_dir: PathBuf::from("/var/lib/otea"),
            rules_dir: PathBuf::from("/etc/otea/rules.d"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_absolute_fhs_paths() {
        let d = Debian.defaults();
        assert!(d.data_dir.is_absolute() && d.rules_dir.is_absolute());
        assert_eq!(d.data_dir, PathBuf::from("/var/lib/otea"));
        assert_eq!(d.rules_dir, PathBuf::from("/etc/otea/rules.d"));
    }
}
