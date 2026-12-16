//! Otea command-line interface (FR-1.20).
//! Subcommands arrive with their tasks; `verify` is the first.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use otea_core::VerifyReport;
use otea_core::config::{Config, MAX_CONFIG_LEN};
use otea_platform::Debian;

/// Exit code for a broken chain.
const EXIT_BROKEN: u8 = 1;
/// Exit code for an I/O or configuration error.
const EXIT_ERROR: u8 = 2;

#[derive(Debug, Parser)]
#[command(name = "otea", version, about = "Otea runtime detection and response")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Verify the hash chain of the security event store.
    Verify {
        /// Configuration file.
        #[arg(long, value_name = "PATH")]
        config: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Verify { config } => verify(&config),
    }
}

fn verify(config_path: &Path) -> anyhow::Result<ExitCode> {
    let text = read_config(config_path)?;
    let loaded = Config::parse(&text, &Debian.defaults())
        .with_context(|| format!("invalid configuration {}", config_path.display()))?;
    let data_dir = loaded.config.general.data_dir;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    let report = runtime
        .block_on(otea_store::verify_path(&data_dir))
        .with_context(|| format!("cannot verify the event store in {}", data_dir.display()))?;
    let (line, code) = report_line(&report);
    println!("{line}");
    Ok(code)
}

/// Reads at most one byte past the limit so `Config::parse` rejects large files cheaply.
/// A config others can write is refused (NFR-1.8).
fn read_config(path: &Path) -> anyhow::Result<String> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mode = file
        .metadata()
        .with_context(|| format!("cannot stat {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o022 != 0 {
        bail!(
            "{} is writable by group or others (mode {:o}); run chmod go-w",
            path.display(),
            mode & 0o777
        );
    }
    let limit = u64::try_from(MAX_CONFIG_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut text = String::new();
    file.take(limit)
        .read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if text.len() > MAX_CONFIG_LEN {
        bail!("{} is larger than {MAX_CONFIG_LEN} bytes", path.display());
    }
    Ok(text)
}

fn report_line(report: &VerifyReport) -> (String, ExitCode) {
    match report {
        VerifyReport::Intact { events } => (format!("ok: {events} events"), ExitCode::SUCCESS),
        VerifyReport::Broken { seq, reason } => (
            format!("chain broken at seq {seq}: {reason}"),
            ExitCode::from(EXIT_BROKEN),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use otea_core::BreakReason;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn report_lines_match_the_documented_output() {
        let (ok, _) = report_line(&VerifyReport::Intact { events: 3 });
        assert_eq!(ok, "ok: 3 events");
        let (broken, _) = report_line(&VerifyReport::Broken {
            seq: 2,
            reason: BreakReason::HashMismatch,
        });
        assert_eq!(
            broken,
            "chain broken at seq 2: hash does not match the stored event"
        );
    }
}
