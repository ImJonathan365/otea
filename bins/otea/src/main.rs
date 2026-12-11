//! Otea command-line interface.
//! Subcommands arrive with their tasks; this entry point only reports the version.
#![forbid(unsafe_code)]

fn main() {
    println!("{}", version_line());
}

/// Returns the name and version printed by the CLI.
fn version_line() -> String {
    format!("otea {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::version_line;

    #[test]
    fn version_line_names_the_binary() {
        assert!(version_line().starts_with("otea "));
    }
}
