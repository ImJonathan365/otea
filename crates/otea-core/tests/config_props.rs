//! The configuration parser never panics on arbitrary input (NFR-1.4).

use std::path::PathBuf;

use otea_core::config::{Config, PlatformDefaults};
use proptest::prelude::*;

fn defaults() -> PlatformDefaults {
    PlatformDefaults {
        data_dir: PathBuf::from("/var/lib/otea"),
        rules_dir: PathBuf::from("/etc/otea/rules.d"),
    }
}

fn tomlish() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        Just("[general]".to_owned()),
        Just("[storage]".to_owned()),
        Just("[responder]".to_owned()),
        Just("[sources.ebpf]".to_owned()),
        Just("[rules.params.\"x.y\"]".to_owned()),
        "[a-z_]{1,20} = \"[0-9]{0,22}[smhdBKMGi]{0,3}\"",
        "[a-z_]{1,20} = -?[0-9]{1,21}",
        "[a-z_]{1,20} = \\[\"[0-9a-f.:/]{0,40}\"\\]",
        any::<String>(),
    ];
    prop::collection::vec(line, 0..20).prop_map(|l| l.join("\n"))
}

proptest! {
    #[test]
    fn never_panics_on_arbitrary_text(text in any::<String>()) {
        let _ = Config::parse(&text, &defaults());
    }

    #[test]
    fn never_panics_on_toml_shaped_text(text in tomlish()) {
        let _ = Config::parse(&text, &defaults());
    }
}
