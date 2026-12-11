//! Configuration: parsing and validation of `otea.toml` (FR-1.1, FR-1.30).
//!
//! Every error names the full key. Defaults that are system paths come from
//! the platform layer through [`PlatformDefaults`].

mod section;
mod units;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;

use crate::ids::RuleId;
use section::Section;
pub use units::ByteSize;
use units::ShowDuration;

/// Largest configuration file accepted, in bytes.
pub const MAX_CONFIG_LEN: usize = 1 << 20;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
const DAY: Duration = Duration::from_secs(86_400);

/// Configuration error; `key` is the full dotted key it concerns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The file is larger than [`MAX_CONFIG_LEN`].
    #[error("configuration file is larger than {MAX_CONFIG_LEN} bytes")]
    TooLarge,
    /// The file is not valid TOML.
    #[error("invalid TOML: {0}")]
    Syntax(String),
    /// A key that Otea does not know.
    #[error("unknown key `{key}`")]
    UnknownKey {
        /// Full key.
        key: String,
    },
    /// A known key with an invalid value.
    #[error("invalid value for `{key}`: {reason}")]
    Invalid {
        /// Full key.
        key: String,
        /// What is wrong and what is expected.
        reason: String,
    },
}

impl ConfigError {
    pub(crate) fn invalid(key: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Invalid {
            key: key.into(),
            reason: reason.into(),
        }
    }
}

/// Defaults that depend on the platform, such as system paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformDefaults {
    /// Default `general.data_dir`.
    pub data_dir: PathBuf,
    /// Default `rules.dir`.
    pub rules_dir: PathBuf,
}

/// Non-fatal finding that `check-config` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigWarning {
    /// `activity.enabled = false` (FR-1.30).
    ActivityDisabled,
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActivityDisabled => {
                f.write_str("activity.enabled is false: hunting and alert context are limited")
            }
        }
    }
}

/// A validated configuration and its warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    /// The configuration.
    pub config: Config,
    /// Warnings to show the operator.
    pub warnings: Vec<ConfigWarning>,
}

/// Validated configuration. `Display` lists every key with its interpreted value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `[general]`.
    pub general: General,
    /// `[storage]`.
    pub storage: Storage,
    /// `[allowlist]`.
    pub allowlist: Allowlist,
    /// `[activity]`.
    pub activity: Activity,
    /// `[sources]`.
    pub sources: Sources,
    /// `[rules]`.
    pub rules: Rules,
    /// `[responder]`.
    pub responder: Responder,
}

/// Operating mode (FR-1.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Record actions without changing nftables.
    DryRun,
    /// Apply actions.
    Enforce,
}

/// What happens to active blocks when Otea stops (FR-1.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnStop {
    /// Leave blocks to expire in the kernel.
    Keep,
    /// Delete the table.
    Remove,
}

/// `[general]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct General {
    /// `mode`.
    pub mode: Mode,
    /// `data_dir`: absolute.
    pub data_dir: PathBuf,
    /// `on_stop`.
    pub on_stop: OnStop,
}

/// `[storage]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Storage {
    /// `retention`: 7 days to 3650 days, and longer than `responder.max_block_duration`.
    pub retention: Duration,
    /// `max_db_size`: at least 10 MB.
    pub max_db_size: ByteSize,
}

/// `[allowlist]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    /// `addresses`: operator-provided entries.
    pub addresses: Vec<IpNet>,
    /// `implicit_resolvers`.
    pub implicit_resolvers: bool,
}

/// `[activity]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    /// `enabled`.
    pub enabled: bool,
    /// `retention`: 1 hour to 30 days.
    pub retention: Duration,
    /// `max_size`: at least 1 MB.
    pub max_size: ByteSize,
}

/// `[sources]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    /// `[sources.ebpf]`.
    pub ebpf: EbpfSources,
}

/// `[sources.ebpf]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfSources {
    /// `process_exec`.
    pub process_exec: bool,
    /// `privilege_change`.
    pub privilege_change: bool,
    /// `outbound_connect`.
    pub outbound_connect: bool,
}

/// `[rules]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Rules {
    /// `bundled`.
    pub bundled: bool,
    /// `dir`: absolute.
    pub dir: PathBuf,
    /// `[rules.params."<rule id>"]`: validated by the rules engine.
    pub params: BTreeMap<RuleId, toml::Table>,
}

impl Eq for Rules {}

/// `[responder]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responder {
    /// `default_block_duration`: 1 minute to 30 days, at most `max_block_duration`.
    pub default_block_duration: Duration,
    /// `max_block_duration`: 1 minute to 30 days.
    pub max_block_duration: Duration,
    /// `max_blocked_entries`: 1 to 1,000,000.
    pub max_blocked_entries: u32,
}

impl Config {
    /// Parses and validates the text of a configuration file.
    pub fn parse(text: &str, defaults: &PlatformDefaults) -> Result<LoadedConfig, ConfigError> {
        if text.len() > MAX_CONFIG_LEN {
            return Err(ConfigError::TooLarge);
        }
        let root: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| syntax_error(text, &e))?;
        let mut top = Section::root(&root);
        let config = Self {
            general: parse_general(&mut top, defaults)?,
            storage: parse_storage(&mut top)?,
            allowlist: parse_allowlist(&mut top)?,
            activity: parse_activity(&mut top)?,
            sources: parse_sources(&mut top)?,
            rules: parse_rules(&mut top, defaults)?,
            responder: parse_responder(&mut top)?,
        };
        top.finish()?;
        config.check_relations()?;
        let mut warnings = Vec::new();
        if !config.activity.enabled {
            warnings.push(ConfigWarning::ActivityDisabled);
        }
        Ok(LoadedConfig { config, warnings })
    }

    fn check_relations(&self) -> Result<(), ConfigError> {
        let r = &self.responder;
        if r.default_block_duration > r.max_block_duration {
            return Err(ConfigError::invalid(
                "responder.default_block_duration",
                "must not exceed responder.max_block_duration",
            ));
        }
        if self.storage.retention <= r.max_block_duration {
            return Err(ConfigError::invalid(
                "storage.retention",
                "must be longer than responder.max_block_duration",
            ));
        }
        if self.general.mode == Mode::Enforce && self.allowlist.addresses.is_empty() {
            return Err(ConfigError::invalid(
                "allowlist.addresses",
                "enforce mode requires at least one operator-provided entry; implicit entries do not count",
            ));
        }
        Ok(())
    }
}

fn parse_general(top: &mut Section<'_>, d: &PlatformDefaults) -> Result<General, ConfigError> {
    let mut s = top.section("general")?;
    let mode = match s.string("mode")? {
        None | Some("dry-run") => Mode::DryRun,
        Some("enforce") => Mode::Enforce,
        Some(_) => return Err(s.invalid("mode", "expected \"dry-run\" or \"enforce\"")),
    };
    let on_stop = match s.string("on_stop")? {
        None | Some("keep") => OnStop::Keep,
        Some("remove") => OnStop::Remove,
        Some(_) => return Err(s.invalid("on_stop", "expected \"keep\" or \"remove\"")),
    };
    let data_dir = s.path("data_dir", &d.data_dir)?;
    if data_dir.parent().is_none() {
        return Err(s.invalid("data_dir", "must not be the filesystem root"));
    }
    s.finish()?;
    Ok(General {
        mode,
        data_dir,
        on_stop,
    })
}

fn parse_storage(top: &mut Section<'_>) -> Result<Storage, ConfigError> {
    let mut s = top.section("storage")?;
    let retention = s.duration("retention", 90 * DAY, 7 * DAY, 3_650 * DAY)?;
    let max_db_size = s.size("max_db_size", 512_000_000, 10_000_000)?;
    s.finish()?;
    Ok(Storage {
        retention,
        max_db_size,
    })
}

fn parse_allowlist(top: &mut Section<'_>) -> Result<Allowlist, ConfigError> {
    let mut s = top.section("allowlist")?;
    let addresses = s.networks("addresses")?;
    let implicit_resolvers = s.bool("implicit_resolvers", true)?;
    s.finish()?;
    Ok(Allowlist {
        addresses,
        implicit_resolvers,
    })
}

fn parse_activity(top: &mut Section<'_>) -> Result<Activity, ConfigError> {
    let mut s = top.section("activity")?;
    let enabled = s.bool("enabled", true)?;
    let retention = s.duration("retention", 48 * HOUR, HOUR, 30 * DAY)?;
    let max_size = s.size("max_size", 256_000_000, 1_000_000)?;
    s.finish()?;
    Ok(Activity {
        enabled,
        retention,
        max_size,
    })
}

fn parse_sources(top: &mut Section<'_>) -> Result<Sources, ConfigError> {
    let mut s = top.section("sources")?;
    let mut e = s.section("ebpf")?;
    let ebpf = EbpfSources {
        process_exec: e.bool("process_exec", true)?,
        privilege_change: e.bool("privilege_change", true)?,
        outbound_connect: e.bool("outbound_connect", true)?,
    };
    e.finish()?;
    s.finish()?;
    Ok(Sources { ebpf })
}

fn parse_rules(top: &mut Section<'_>, d: &PlatformDefaults) -> Result<Rules, ConfigError> {
    let mut s = top.section("rules")?;
    let bundled = s.bool("bundled", true)?;
    let dir = s.path("dir", &d.rules_dir)?;
    let params = s.rule_params("params")?;
    s.finish()?;
    Ok(Rules {
        bundled,
        dir,
        params,
    })
}

fn parse_responder(top: &mut Section<'_>) -> Result<Responder, ConfigError> {
    let mut s = top.section("responder")?;
    let default_block_duration = s.duration("default_block_duration", HOUR, MINUTE, 30 * DAY)?;
    let max_block_duration = s.duration("max_block_duration", 24 * HOUR, MINUTE, 30 * DAY)?;
    let max_blocked_entries = s.integer("max_blocked_entries", 10_000, 1, 1_000_000)?;
    s.finish()?;
    Ok(Responder {
        default_block_duration,
        max_block_duration,
        max_blocked_entries,
    })
}

/// Builds a syntax error whose message is escaped, since toml echoes raw keys.
fn syntax_error(text: &str, e: &toml::de::Error) -> ConfigError {
    let message =
        crate::provenance::UntrustedText::sanitize_with_limit(e.message().as_bytes(), 256);
    match e.span() {
        Some(span) => {
            let line = text
                .get(..span.start)
                .map_or(0, |before| before.matches('\n').count())
                + 1;
            ConfigError::Syntax(format!("line {line}: {message}"))
        }
        None => ConfigError::Syntax(message.to_string()),
    }
}

/// Escaped, bounded copy of operator text for error messages.
pub(crate) fn echo(s: &str) -> crate::provenance::UntrustedText {
    crate::provenance::UntrustedText::sanitize_with_limit(s.as_bytes(), 80)
}

/// True if `path` is absolute and has no `.` or `..` components.
pub(crate) fn is_clean_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DryRun => "dry-run",
            Self::Enforce => "enforce",
        })
    }
}

impl fmt::Display for OnStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "keep",
            Self::Remove => "remove",
        })
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = &self.general;
        writeln!(f, "general.mode = {}", g.mode)?;
        writeln!(f, "general.data_dir = {}", g.data_dir.display())?;
        writeln!(f, "general.on_stop = {}", g.on_stop)?;
        writeln!(
            f,
            "storage.retention = {}",
            ShowDuration(self.storage.retention)
        )?;
        writeln!(f, "storage.max_db_size = {}", self.storage.max_db_size)?;
        let addrs: Vec<String> = self
            .allowlist
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect();
        writeln!(f, "allowlist.addresses = [{}]", addrs.join(", "))?;
        writeln!(
            f,
            "allowlist.implicit_resolvers = {}",
            self.allowlist.implicit_resolvers
        )?;
        writeln!(f, "activity.enabled = {}", self.activity.enabled)?;
        writeln!(
            f,
            "activity.retention = {}",
            ShowDuration(self.activity.retention)
        )?;
        writeln!(f, "activity.max_size = {}", self.activity.max_size)?;
        let e = &self.sources.ebpf;
        writeln!(f, "sources.ebpf.process_exec = {}", e.process_exec)?;
        writeln!(f, "sources.ebpf.privilege_change = {}", e.privilege_change)?;
        writeln!(f, "sources.ebpf.outbound_connect = {}", e.outbound_connect)?;
        writeln!(f, "rules.bundled = {}", self.rules.bundled)?;
        writeln!(f, "rules.dir = {}", self.rules.dir.display())?;
        for (id, table) in &self.rules.params {
            writeln!(f, "rules.params.\"{id}\" = {} keys", table.len())?;
        }
        let r = &self.responder;
        writeln!(
            f,
            "responder.default_block_duration = {}",
            ShowDuration(r.default_block_duration)
        )?;
        writeln!(
            f,
            "responder.max_block_duration = {}",
            ShowDuration(r.max_block_duration)
        )?;
        writeln!(
            f,
            "responder.max_blocked_entries = {}",
            r.max_blocked_entries
        )
    }
}

#[cfg(test)]
mod tests;
