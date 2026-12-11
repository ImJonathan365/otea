//! Typed access to one TOML table that tracks its full key path and rejects
//! keys nobody read.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use toml::{Table, Value};

use super::units::{ByteSize, parse_duration};
use super::{ConfigError, echo, is_clean_absolute};
use crate::ids::RuleId;
use crate::provenance::is_forbidden;

static EMPTY: std::sync::LazyLock<Table> = std::sync::LazyLock::new(Table::new);

/// Upper bound on list entries, so a hostile file cannot allocate without limit.
const MAX_LIST_LEN: usize = 4_096;

pub(super) struct Section<'a> {
    path: String,
    table: &'a Table,
    read: Vec<&'static str>,
}

impl<'a> Section<'a> {
    pub(super) fn root(table: &'a Table) -> Self {
        Self {
            path: String::new(),
            table,
            read: Vec::new(),
        }
    }

    fn key(&self, k: &str) -> String {
        if self.path.is_empty() {
            k.to_owned()
        } else {
            format!("{}.{k}", self.path)
        }
    }

    pub(super) fn invalid(&self, k: &str, reason: impl Into<String>) -> ConfigError {
        ConfigError::invalid(self.key(k), reason)
    }

    fn take(&mut self, k: &'static str) -> Option<&'a Value> {
        self.read.push(k);
        self.table.get(k)
    }

    /// A sub-table; absent tables behave as empty ones so defaults apply.
    pub(super) fn section(&mut self, k: &'static str) -> Result<Section<'a>, ConfigError> {
        let table = match self.take(k) {
            None => &EMPTY,
            Some(Value::Table(t)) => t,
            Some(_) => return Err(self.invalid(k, "expected a table")),
        };
        Ok(Section {
            path: self.key(k),
            table,
            read: Vec::new(),
        })
    }

    pub(super) fn bool(&mut self, k: &'static str, default: bool) -> Result<bool, ConfigError> {
        match self.take(k) {
            None => Ok(default),
            Some(Value::Boolean(b)) => Ok(*b),
            Some(_) => Err(self.invalid(k, "expected true or false")),
        }
    }

    pub(super) fn string(&mut self, k: &'static str) -> Result<Option<&'a str>, ConfigError> {
        match self.take(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(self.invalid(k, "expected a string")),
        }
    }

    pub(super) fn integer(
        &mut self,
        k: &'static str,
        default: u32,
        min: u32,
        max: u32,
    ) -> Result<u32, ConfigError> {
        let n = match self.take(k) {
            None => return Ok(default),
            Some(Value::Integer(n)) => *n,
            Some(_) => return Err(self.invalid(k, "expected an integer")),
        };
        u32::try_from(n)
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| self.invalid(k, format!("expected an integer from {min} to {max}")))
    }

    pub(super) fn path(&mut self, k: &'static str, default: &Path) -> Result<PathBuf, ConfigError> {
        let path = match self.string(k)? {
            None => default.to_path_buf(),
            Some(s) if s.chars().any(is_forbidden) => {
                return Err(self.invalid(k, "path contains a control or invisible character"));
            }
            Some(s) => PathBuf::from(s),
        };
        if !is_clean_absolute(&path) {
            return Err(self.invalid(k, "expected an absolute path without . or .. components"));
        }
        Ok(path)
    }

    pub(super) fn duration(
        &mut self,
        k: &'static str,
        default: Duration,
        min: Duration,
        max: Option<Duration>,
    ) -> Result<Duration, ConfigError> {
        let d = match self.string(k)? {
            None => return Ok(default),
            Some(s) => parse_duration(s).map_err(|r| self.invalid(k, r))?,
        };
        if d < min {
            return Err(self.invalid(k, format!("must be at least {}", show(min))));
        }
        if let Some(max) = max.filter(|m| d > *m) {
            return Err(self.invalid(k, format!("must be at most {}", show(max))));
        }
        Ok(d)
    }

    pub(super) fn size(
        &mut self,
        k: &'static str,
        default: u64,
        min: u64,
    ) -> Result<ByteSize, ConfigError> {
        let size = match self.string(k)? {
            None => return Ok(ByteSize::from_bytes(default)),
            Some(s) => ByteSize::parse(s).map_err(|r| self.invalid(k, r))?,
        };
        if size.bytes() < min {
            return Err(self.invalid(k, format!("must be at least {min} bytes")));
        }
        Ok(size)
    }

    /// A list of addresses or CIDR ranges; host bits must be zero.
    pub(super) fn networks(&mut self, k: &'static str) -> Result<Vec<IpNet>, ConfigError> {
        let items = match self.take(k) {
            None => return Ok(Vec::new()),
            Some(Value::Array(a)) if a.len() <= MAX_LIST_LEN => a,
            Some(Value::Array(_)) => {
                return Err(self.invalid(k, format!("at most {MAX_LIST_LEN} entries")));
            }
            Some(_) => return Err(self.invalid(k, "expected a list of addresses")),
        };
        let mut out = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let key = format!("{k}[{i}]");
            let Value::String(s) = item else {
                return Err(self.invalid(&key, "expected a string"));
            };
            out.push(parse_network(s).map_err(|r| self.invalid(&key, r))?);
        }
        Ok(out)
    }

    /// `[rules.params."<rule id>"]` tables, kept raw for the rules engine.
    pub(super) fn rule_params(
        &mut self,
        k: &'static str,
    ) -> Result<BTreeMap<RuleId, Table>, ConfigError> {
        let table = match self.take(k) {
            None => return Ok(BTreeMap::new()),
            Some(Value::Table(t)) => t,
            Some(_) => return Err(self.invalid(k, "expected a table")),
        };
        let mut out = BTreeMap::new();
        for (id, value) in table {
            let key = format!("{k}.\"{}\"", echo(id));
            let rule = RuleId::parse(id).map_err(|e| self.invalid(&key, e.to_string()))?;
            let Value::Table(params) = value else {
                return Err(self.invalid(&key, "expected a table"));
            };
            out.insert(rule, params.clone());
        }
        Ok(out)
    }

    /// Fails on the first key of this table that no accessor read.
    pub(super) fn finish(self) -> Result<(), ConfigError> {
        match self.table.keys().find(|k| !self.read.contains(&k.as_str())) {
            Some(k) => Err(ConfigError::UnknownKey {
                key: self.key(&echo(k).to_string()),
            }),
            None => Ok(()),
        }
    }
}

fn parse_network(s: &str) -> Result<IpNet, String> {
    if let Ok(addr) = s.parse::<IpAddr>() {
        return Ok(IpNet::from(addr));
    }
    let net: IpNet = s
        .parse()
        .map_err(|_| format!("`{}` is not an IP address or CIDR range", echo(s)))?;
    if net.trunc() != net {
        return Err(format!(
            "`{s}` has host bits set; did you mean {}?",
            net.trunc()
        ));
    }
    Ok(net)
}

fn show(d: Duration) -> String {
    super::units::ShowDuration(d).to_string()
}
