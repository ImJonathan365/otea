use super::*;

fn defaults() -> PlatformDefaults {
    PlatformDefaults {
        data_dir: PathBuf::from("/var/lib/otea"),
        rules_dir: PathBuf::from("/etc/otea/rules.d"),
    }
}

fn parse(text: &str) -> Result<LoadedConfig, ConfigError> {
    Config::parse(text, &defaults())
}

fn error_key(text: &str) -> String {
    match parse(text) {
        Err(ConfigError::UnknownKey { key }) | Err(ConfigError::Invalid { key, .. }) => key,
        other => panic!("expected a key error, got {other:?}"),
    }
}

const EXAMPLE: &str = r#"
[general]
mode = "dry-run"
data_dir = "/var/lib/otea"
on_stop = "keep"

[storage]
retention = "90d"
max_db_size = "512MB"

[allowlist]
addresses = ["192.0.2.10"]
implicit_resolvers = true

[activity]
enabled = true
retention = "48h"
max_size = "256MB"

[sources.ebpf]
process_exec = true
privilege_change = true
outbound_connect = true

[rules]
bundled = true
dir = "/etc/otea/rules.d"

[rules.params."priv.unexpected_root"]
extra_expected = []

[responder]
default_block_duration = "1h"
max_block_duration = "24h"
max_blocked_entries = 10000
"#;

#[test]
fn empty_file_yields_documented_defaults() {
    let loaded = parse("").unwrap();
    let c = loaded.config;
    assert_eq!(c.general.mode, Mode::DryRun);
    assert_eq!(c.general.on_stop, OnStop::Keep);
    assert_eq!(c.general.data_dir, PathBuf::from("/var/lib/otea"));
    assert_eq!(c.storage.retention, 90 * DAY);
    assert_eq!(c.storage.max_db_size.bytes(), 512_000_000);
    assert!(c.allowlist.addresses.is_empty());
    assert!(c.allowlist.implicit_resolvers);
    assert!(c.activity.enabled);
    assert_eq!(c.activity.retention, 48 * HOUR);
    assert_eq!(c.activity.max_size.bytes(), 256_000_000);
    assert!(c.sources.ebpf.process_exec && c.sources.ebpf.privilege_change);
    assert!(c.sources.ebpf.outbound_connect);
    assert!(c.rules.bundled);
    assert_eq!(c.rules.dir, PathBuf::from("/etc/otea/rules.d"));
    assert_eq!(c.responder.default_block_duration, HOUR);
    assert_eq!(c.responder.max_block_duration, 24 * HOUR);
    assert_eq!(c.responder.max_blocked_entries, 10_000);
    assert!(loaded.warnings.is_empty());
}

#[test]
fn documented_example_matches_defaults() {
    let example = parse(EXAMPLE).unwrap().config;
    let mut defaults = parse("").unwrap().config;
    defaults.allowlist.addresses = vec!["192.0.2.10/32".parse().unwrap()];
    defaults.rules.params = example.rules.params.clone();
    assert_eq!(example, defaults);
    let params = example
        .rules
        .params
        .get(&RuleId::parse("priv.unexpected_root").unwrap());
    assert!(params.is_some_and(|t| t.contains_key("extra_expected")));
}

/// AC-1.15: an unknown key is rejected and named.
#[test]
fn unknown_keys_name_the_full_key() {
    assert_eq!(error_key("bogus = 1"), "bogus");
    assert_eq!(error_key("[general]\nmodee = \"enforce\""), "general.modee");
    assert_eq!(
        error_key("[sources.ebpf]\nfile_open = true"),
        "sources.ebpf.file_open"
    );
    assert_eq!(error_key("[sources]\nlogs = true"), "sources.logs");
    assert_eq!(error_key("[nope]"), "nope");
}

/// AC-1.15: an invalid value is rejected and its key named.
#[test]
fn invalid_values_name_the_full_key() {
    let cases = [
        ("[general]\nmode = \"on\"", "general.mode"),
        ("[general]\nmode = 1", "general.mode"),
        ("[general]\non_stop = \"flush\"", "general.on_stop"),
        ("[general]\ndata_dir = \"var/lib\"", "general.data_dir"),
        ("[general]\ndata_dir = \"/var/../etc\"", "general.data_dir"),
        ("[general]\ndata_dir = \"/\"", "general.data_dir"),
        (
            "[general]\ndata_dir = \"/var/\u{202E}x\"",
            "general.data_dir",
        ),
        ("general = 3", "general"),
        ("[storage]\nretention = \"6d\"", "storage.retention"),
        ("[storage]\nretention = \"90 days\"", "storage.retention"),
        ("[storage]\nmax_db_size = \"9MB\"", "storage.max_db_size"),
        ("[storage]\nmax_db_size = 512", "storage.max_db_size"),
        (
            "[allowlist]\naddresses = \"192.0.2.1\"",
            "allowlist.addresses",
        ),
        (
            "[allowlist]\naddresses = [\"192.0.2.1\", \"nope\"]",
            "allowlist.addresses[1]",
        ),
        (
            "[allowlist]\naddresses = [\"192.0.2.1/24\"]",
            "allowlist.addresses[0]",
        ),
        ("[allowlist]\naddresses = [7]", "allowlist.addresses[0]"),
        (
            "[allowlist]\nimplicit_resolvers = \"yes\"",
            "allowlist.implicit_resolvers",
        ),
        ("[activity]\nretention = \"59m\"", "activity.retention"),
        ("[activity]\nretention = \"31d\"", "activity.retention"),
        ("[activity]\nmax_size = \"999KB\"", "activity.max_size"),
        ("[rules]\ndir = \"rules.d\"", "rules.dir"),
        ("[rules.params]\nBad = {}", "rules.params.\"Bad\""),
        (
            "[rules.params]\n\"exec.from_tmp\" = 1",
            "rules.params.\"exec.from_tmp\"",
        ),
        (
            "[responder]\ndefault_block_duration = \"59s\"",
            "responder.default_block_duration",
        ),
        (
            "[responder]\nmax_block_duration = \"30s\"",
            "responder.max_block_duration",
        ),
        (
            "[responder]\nmax_blocked_entries = 0",
            "responder.max_blocked_entries",
        ),
        (
            "[responder]\nmax_blocked_entries = 1000001",
            "responder.max_blocked_entries",
        ),
        (
            "[responder]\nmax_blocked_entries = -1",
            "responder.max_blocked_entries",
        ),
        (
            "[responder]\nmax_blocked_entries = \"10\"",
            "responder.max_blocked_entries",
        ),
    ];
    for (text, key) in cases {
        assert_eq!(error_key(text), key, "{text}");
    }
}

#[test]
fn cross_key_limits_are_enforced() {
    let text = "[responder]\ndefault_block_duration = \"2d\"\nmax_block_duration = \"1d\"";
    assert_eq!(error_key(text), "responder.default_block_duration");
    let text = "[storage]\nretention = \"7d\"\n[responder]\nmax_block_duration = \"7d\"";
    assert_eq!(error_key(text), "storage.retention");
}

/// AC-1.9: enforce mode without an allowlist entry is rejected.
#[test]
fn enforce_requires_an_operator_allowlist_entry() {
    assert_eq!(
        error_key("[general]\nmode = \"enforce\""),
        "allowlist.addresses"
    );
    let ok = "[general]\nmode = \"enforce\"\n[allowlist]\naddresses = [\"2001:db8::/32\"]";
    assert_eq!(parse(ok).unwrap().config.general.mode, Mode::Enforce);
}

#[test]
fn minimum_values_are_accepted() {
    let text = r#"
[storage]
retention = "7d"
max_db_size = "10MB"
[activity]
retention = "1h"
max_size = "1MB"
[responder]
default_block_duration = "1m"
max_block_duration = "1m"
max_blocked_entries = 1
"#;
    assert!(parse(text).is_ok());
    assert!(parse("[activity]\nretention = \"30d\"").is_ok());
    assert!(parse("[responder]\nmax_blocked_entries = 1000000").is_ok());
}

#[test]
fn activity_disabled_is_a_warning() {
    let loaded = parse("[activity]\nenabled = false").unwrap();
    assert_eq!(loaded.warnings, vec![ConfigWarning::ActivityDisabled]);
}

#[test]
fn syntax_and_size_errors() {
    assert!(matches!(parse("[general"), Err(ConfigError::Syntax(_))));
    let big = format!("# {}", "x".repeat(MAX_CONFIG_LEN));
    assert_eq!(parse(&big), Err(ConfigError::TooLarge));
}

#[test]
fn duplicate_key_message_is_escaped_and_has_a_line() {
    let text = "[general]\n\n\"a\u{202E}b\" = 1\n\"a\u{202E}b\" = 2\n";
    let Err(ConfigError::Syntax(msg)) = parse(text) else {
        panic!("expected a syntax error");
    };
    assert!(!msg.contains('\u{202E}'), "{msg}");
    assert!(msg.starts_with("line 4:"), "{msg}");
}

#[test]
fn error_messages_escape_operator_text() {
    let err = parse("[storage]\nretention = \"\\u001B[31m\"")
        .unwrap_err()
        .to_string();
    assert!(!err.contains('\u{1b}'), "{err}");
    assert!(err.contains("\\u{001B}"), "{err}");
    let err = parse("\"\u{202E}\" = 1").unwrap_err().to_string();
    assert!(!err.contains('\u{202E}'), "{err}");
}

#[test]
fn display_shows_interpreted_values() {
    let shown = parse(EXAMPLE).unwrap().config.to_string();
    assert!(
        shown.contains("storage.retention = 90d (7776000 s)"),
        "{shown}"
    );
    assert!(
        shown.contains("storage.max_db_size = 512000000 bytes"),
        "{shown}"
    );
    assert!(
        shown.contains("responder.default_block_duration = 1h (3600 s)"),
        "{shown}"
    );
    assert!(
        shown.contains("allowlist.addresses = [192.0.2.10/32]"),
        "{shown}"
    );
    assert!(
        shown.contains("rules.params.\"priv.unexpected_root\" = 1 keys"),
        "{shown}"
    );
}

/// AC-1.15: durations above the documented maximum are rejected and named.
#[test]
fn durations_above_the_maximum_are_rejected() {
    for text in [
        "[storage]\nretention = \"3651d\"",
        "[responder]\nmax_block_duration = \"31d\"",
        "[responder]\ndefault_block_duration = \"9999999999999999d\"",
    ] {
        let err = parse(text).unwrap_err().to_string();
        assert!(
            err.contains("retention") || err.contains("block_duration"),
            "{err}"
        );
    }
}
