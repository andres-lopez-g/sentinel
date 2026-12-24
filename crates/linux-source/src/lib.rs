//! Linux systemd journal source adapter.
//!
//! The parser is pure and compiles on every platform so tests and the
//! synthetic replay tool can exercise it without systemd. The `journalctl`
//! wrapper at the bottom is the only code that touches the host.

mod health;
mod journal;
mod parser;

pub use health::{
    assess_journal_health, JournalHealth, JournalHealthThresholds, JOURNAL_COVERAGE_LOW,
    JOURNAL_SILENCE,
};
pub use journal::{parse_entries, JournalEntry, JournalSource, SourceError};
pub use parser::{
    normalize_journal_entry, parse_ssh_message, parse_sudo_message, SshAuth, SudoCommand,
    COMMAND_FAILURE_CODE, COMMAND_SUCCESS_CODE, FAILURE_CODE, LINUX_JOURNAL_SOURCE,
    LINUX_NAMESPACE, SUCCESS_CODE, SUDO_IDENTIFIER,
};

/// Identifiers queried by the local collector.
pub const JOURNAL_IDENTIFIERS: [&str; 3] = ["sshd", "sshd-session", "sudo"];

/// SSH identifiers queried by the local collector.
pub const SSH_IDENTIFIERS: [&str; 2] = ["sshd", "sshd-session"];

pub use parser::LinuxParseError;
