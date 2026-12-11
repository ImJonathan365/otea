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

/// Every duration key, with the section it lives in.
const DURATION_KEYS: [(&str, &str); 4] = [
    ("storage", "retention"),
    ("activity", "retention"),
    ("responder", "default_block_duration"),
    ("responder", "max_block_duration"),
];

fn accepted_durations(c: &Config) -> [std::time::Duration; 4] {
    [
        c.storage.retention,
        c.activity.retention,
        c.responder.default_block_duration,
        c.responder.max_block_duration,
    ]
}

proptest! {
    /// Accepted durations can be added to the current time without overflow,
    /// so expiry and retention arithmetic downstream cannot panic.
    #[test]
    fn accepted_durations_fit_in_a_timestamp(
        key in 0..DURATION_KEYS.len(),
        n in prop_oneof![0u64..100_000, any::<u64>()],
        unit in prop::sample::select(vec!["s", "m", "h", "d"]),
    ) {
        let (section, name) = DURATION_KEYS[key];
        let text = format!("[{section}]\n{name} = \"{n}{unit}\"\n");
        if let Ok(loaded) = Config::parse(&text, &defaults()) {
            let now = time::OffsetDateTime::now_utc();
            for d in accepted_durations(&loaded.config) {
                let d = time::Duration::try_from(d).expect("accepted duration fits time::Duration");
                prop_assert!(now.checked_add(d).is_some());
            }
        }
    }

    #[test]
    fn never_panics_on_arbitrary_text(text in any::<String>()) {
        let _ = Config::parse(&text, &defaults());
    }

    #[test]
    fn never_panics_on_toml_shaped_text(text in tomlish()) {
        let _ = Config::parse(&text, &defaults());
    }
}
