#![no_main]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use otea_core::config::{Config, PlatformDefaults};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let defaults = PlatformDefaults {
        data_dir: PathBuf::from("/var/lib/otea"),
        rules_dir: PathBuf::from("/etc/otea/rules.d"),
    };
    if let Ok(loaded) = Config::parse(text, &defaults) {
        let _ = loaded.config.to_string();
    }
});
