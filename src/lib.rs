//! age-agent: caches unlocked age identities in a daemon, exposed to age clients as a plugin.

#[cfg(unix)]
pub mod autolock;
#[cfg(windows)]
#[path = "autolock_windows.rs"]
pub mod autolock;
pub mod client;
pub mod config;
pub mod daemon;
pub mod identities;
pub mod plugin;
pub mod prompt;
pub mod protocol;
pub mod stub;
pub mod sys;
