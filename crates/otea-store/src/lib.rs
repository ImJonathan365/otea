//! Otea storage: the SQLite `EventStore` with its hash chain (ADR-0005) and,
//! later, the activity log (ADR-0027). The only crate that contains SQL.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn crate_links_core() {
        assert_eq!(otea_core::Severity::Info.as_str(), "info");
    }
}
