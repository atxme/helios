//! Command line of `orion --headless`, shared by the Linux relay and the
//! Windows relay (`headless_relay`).
//!
//! Reading the options and the session token, and the two exit codes that
//! the headless modes return. Nothing here starts an engine.

// Until the Windows relay uses them, the Linux-only items are unused on Windows.
#![cfg_attr(windows, allow(dead_code))]

use std::path::PathBuf;

use orion_engine::session::SessionToken;

/// Exit code: the start-up failed before the session (vault, journal, backend).
pub const HEADLESS_STARTUP_FAILED: i32 = 70;

/// Exit code: the session ended on a refused hello, an unreadable or oversized
/// frame, or a client that stopped reading.
pub const HEADLESS_SESSION_BROKEN: i32 = 71;

/// The variable that carries the session token, read before any thread starts.
pub const TOKEN_ENV: &str = "ORION_HEADLESS_TOKEN";

/// Options of `orion --headless`.
#[derive(Debug, PartialEq, Eq)]
pub struct HeadlessArgs {
    /// Persistent test vault: its directory and its key file, given together.
    pub vault: Option<(PathBuf, PathBuf)>,
    /// Simulated backend: no WireGuard and no privilege.
    pub dry_run: bool,
    /// Journal file. Defaults to `orion.log` in the vault directory.
    pub log: Option<PathBuf>,
}

impl HeadlessArgs {
    /// Reads the options after the program name.
    ///
    /// `Ok(None)` when `--headless` is absent: the arguments belong to the
    /// window, which may receive profile paths from the file association.
    pub fn parse(args: &[String]) -> Result<Option<Self>, String> {
        if !args.iter().any(|word| word == "--headless") {
            return Ok(None);
        }
        let mut vault_dir: Option<PathBuf> = None;
        let mut vault_key: Option<PathBuf> = None;
        let mut dry_run = false;
        let mut log: Option<PathBuf> = None;
        let mut words = args.iter();
        while let Some(word) = words.next() {
            match word.as_str() {
                "--headless" => {}
                "--dry-run" => {
                    if dry_run {
                        return Err("--dry-run est donné deux fois".into());
                    }
                    dry_run = true;
                }
                "--vault-dir" => once(&mut vault_dir, word, value(&mut words, word)?)?,
                "--vault-key" => once(&mut vault_key, word, value(&mut words, word)?)?,
                "--log" => once(&mut log, word, value(&mut words, word)?)?,
                other => return Err(format!("option inconnue en mode headless : {other}")),
            }
        }
        let vault = match (vault_dir, vault_key) {
            (None, None) => None,
            (Some(dir), Some(key)) => Some((dir, key)),
            (Some(_), None) => return Err("--vault-dir exige --vault-key".into()),
            (None, Some(_)) => return Err("--vault-key exige --vault-dir".into()),
        };
        Ok(Some(Self {
            vault,
            dry_run,
            log,
        }))
    }
}

/// The path that follows an option, which must be present.
fn value<'a>(
    words: &mut impl Iterator<Item = &'a String>,
    option: &str,
) -> Result<PathBuf, String> {
    words
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{option} attend une valeur"))
}

/// Stores the value of an option that may be given once only.
fn once(slot: &mut Option<PathBuf>, option: &str, path: PathBuf) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{option} est donné deux fois"));
    }
    *slot = Some(path);
    Ok(())
}

/// Reads the session token from [`TOKEN_ENV`]. The value is never echoed.
pub fn token_from_env() -> Result<SessionToken, String> {
    let text = std::env::var(TOKEN_ENV)
        .map_err(|_| format!("{TOKEN_ENV} absente : le jeton de session est requis"))?;
    SessionToken::parse(&text).map_err(|_| format!("{TOKEN_ENV} invalide"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }

    #[test]
    fn parse_without_headless_is_none() {
        assert_eq!(HeadlessArgs::parse(&args(&[])), Ok(None));
        assert_eq!(HeadlessArgs::parse(&args(&["--dry-run"])), Ok(None));
    }

    #[test]
    fn parse_headless_alone_has_defaults() {
        assert_eq!(
            HeadlessArgs::parse(&args(&["--headless"])),
            Ok(Some(HeadlessArgs {
                vault: None,
                dry_run: false,
                log: None,
            }))
        );
    }

    #[test]
    fn parse_reads_dry_run_and_log() {
        let parsed =
            HeadlessArgs::parse(&args(&["--headless", "--dry-run", "--log", "journal.log"]))
                .expect("valid options")
                .expect("headless is requested");
        assert!(parsed.dry_run);
        assert_eq!(parsed.log.as_deref(), Some(Path::new("journal.log")));
        assert_eq!(parsed.vault, None);
    }

    #[test]
    fn parse_reads_the_vault_pair() {
        let parsed = HeadlessArgs::parse(&args(&[
            "--headless",
            "--vault-dir",
            "vault",
            "--vault-key",
            "key",
        ]))
        .expect("valid options")
        .expect("headless is requested");
        assert_eq!(
            parsed.vault,
            Some((PathBuf::from("vault"), PathBuf::from("key")))
        );
    }

    #[test]
    fn parse_refuses_a_vault_dir_without_its_key() {
        assert!(HeadlessArgs::parse(&args(&["--headless", "--vault-dir", "vault"])).is_err());
    }

    #[test]
    fn parse_refuses_a_vault_key_without_its_dir() {
        assert!(HeadlessArgs::parse(&args(&["--headless", "--vault-key", "key"])).is_err());
    }

    #[test]
    fn parse_refuses_an_unknown_option() {
        assert!(HeadlessArgs::parse(&args(&["--headless", "--bogus"])).is_err());
    }

    #[test]
    fn parse_refuses_an_option_without_its_value() {
        assert!(HeadlessArgs::parse(&args(&["--headless", "--log"])).is_err());
    }

    #[test]
    fn parse_refuses_a_repeated_option() {
        assert!(HeadlessArgs::parse(&args(&["--headless", "--log", "a", "--log", "b"])).is_err());
    }

    #[test]
    fn the_exit_codes_are_the_documented_ones() {
        assert_eq!(HEADLESS_STARTUP_FAILED, 70);
        assert_eq!(HEADLESS_SESSION_BROKEN, 71);
        assert_eq!(orion_engine::lifecycle::BAD_ARGUMENTS, 2);
    }
}
