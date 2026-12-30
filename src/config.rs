//! `~/.config/age-agent/config.toml` and the paths around it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{env, fs, io};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
#[serde(default)]
pub struct Config {
    #[serde(rename = "identity")]
    pub identities: Vec<IdentityEntry>,
    pub agent: AgentConfig,
    pub prompt: PromptConfig,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct IdentityEntry {
    pub file: String,
    /// Hex stub references, written by setup.
    pub refs: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(default)]
pub struct AgentConfig {
    pub idle_timeout: String,
    pub max_lifetime: String,
    pub lock_on_screen_lock: bool,
    pub lock_on_suspend: bool,
    pub confirm_each_use: bool,
    pub log: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            idle_timeout: "15m".into(),
            max_lifetime: "8h".into(),
            lock_on_screen_lock: true,
            lock_on_suspend: true,
            confirm_each_use: false,
            log: false,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(default)]
pub struct PromptConfig {
    /// auto | terminal | pinentry | native (Windows)
    pub mode: String,
    /// Absolute path only (SEC-8).
    pub pinentry: Option<String>,
}

impl Default for PromptConfig {
    fn default() -> Self {
        Self { mode: "auto".into(), pinentry: None }
    }
}

impl Config {
    pub fn load() -> io::Result<Self> {
        let path = config_path()?;
        match fs::read_to_string(&path) {
            Ok(s) => toml::from_str(&s)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn to_toml(&self) -> io::Result<String> {
        toml::to_string_pretty(self).map_err(io::Error::other)
    }

    pub fn idle_timeout(&self) -> io::Result<Duration> {
        parse_duration(&self.agent.idle_timeout)
    }

    pub fn max_lifetime(&self) -> io::Result<Duration> {
        parse_duration(&self.agent.max_lifetime)
    }
}

/// A new version of a file, written next to it. `commit` puts it in place in one step, so
/// readers see the old text or the new one and the old file's bytes are never touched.
/// Dropped without a commit, it leaves no trace.
pub struct Staged {
    tmp: PathBuf,
    dest: PathBuf,
}

impl Staged {
    /// A symlink at `path` is kept and the file it points to is replaced. The new file keeps
    /// the permissions of the one it replaces.
    pub fn new(path: &Path, text: &str) -> io::Result<Self> {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
        let (dest, old) = match fs::canonicalize(path) {
            Ok(p) => {
                let meta = fs::metadata(&p).map_err(named)?;
                if !meta.is_file() {
                    return Err(named(io::Error::other("not a regular file")));
                }
                (p, Some(meta.permissions()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(path).is_err() => {
                (path.to_path_buf(), None)
            }
            Err(e) => return Err(named(e)), // including a dangling symlink
        };
        let mut name = std::ffi::OsString::from(".");
        name.push(dest.file_name().expect("a file path has a name"));
        name.push(format!(".{}.tmp", std::process::id()));
        let tmp = dest.with_file_name(name);
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(named)?;
        let staged = Self { tmp, dest };
        file.write_all(text.as_bytes()).map_err(named)?;
        if let Some(p) = old {
            fs::set_permissions(&staged.tmp, p).map_err(named)?;
        }
        file.sync_all().map_err(named)?;
        Ok(staged)
    }

    pub fn commit(self) -> io::Result<()> {
        fs::rename(&self.tmp, &self.dest)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.dest.display())))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp); // already gone after a commit
    }
}

/// Parses `0`, `90s`, `15m`, `8h`, `1d`. A bare number is seconds. Zero means "none".
pub fn parse_duration(s: &str) -> io::Result<Duration> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("invalid duration {s:?}"));
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().map_err(|_| bad())?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(bad()),
    };
    n.checked_mul(mult).map(Duration::from_secs).ok_or_else(bad)
}

/// `$XDG_CONFIG_HOME/age-agent`, else `~/.config/age-agent`; on Windows `%APPDATA%\age-agent`
/// unless `XDG_CONFIG_HOME` is set.
pub fn config_dir() -> io::Result<PathBuf> {
    if let Some(dir) = env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir).join("age-agent"));
    }
    #[cfg(windows)]
    if let Some(dir) = env::var_os("APPDATA").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir).join("age-agent"));
    }
    Ok(home()?.join(".config").join("age-agent"))
}

pub fn config_path() -> io::Result<PathBuf> {
    Ok(config_dir()?.join("config.toml"))
}

pub fn stub_file_path() -> io::Result<PathBuf> {
    Ok(config_dir()?.join("identities.txt"))
}

/// SEC-5: `\\.\pipe\age-agent-<user SID>`. `AGE_AGENT_INSTANCE` (letters, digits, `-`, `_`)
/// appends a suffix to run a separate agent, e.g. for tests; the name always keeps the SID,
/// and the client still checks who serves it.
#[cfg(windows)]
pub fn socket_path() -> io::Result<PathBuf> {
    let mut name = format!(r"\\.\pipe\age-agent-{}", crate::sys::current_sid()?);
    if let Some(inst) = env::var_os("AGE_AGENT_INSTANCE").filter(|i| !i.is_empty()) {
        let inst = inst.to_str().filter(|i| {
            i.len() <= 64 && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        let inst = inst.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid AGE_AGENT_INSTANCE"))?;
        name = format!("{name}-{inst}");
    }
    Ok(PathBuf::from(name))
}

/// SEC-4: `$XDG_RUNTIME_DIR/age-agent/agent.sock`. On Linux there is no fallback: the only
/// candidate would sit under the shared `/tmp`, where another user can create the directory
/// first and keep the agent from ever starting. macOS has a private per-user temp dir.
#[cfg(unix)]
pub fn socket_path() -> io::Result<PathBuf> {
    let base = match env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        #[cfg(target_os = "macos")]
        None => env::temp_dir(),
        #[cfg(not(target_os = "macos"))]
        None => {
            return Err(io::Error::other(
                "XDG_RUNTIME_DIR is not set; age-agent needs the session's private runtime directory",
            ));
        }
    };
    Ok(base.join("age-agent").join("agent.sock"))
}

/// `HOME`; on Windows `USERPROFILE` when `HOME` is unset (Git Bash and MSYS set `HOME`).
pub fn home() -> io::Result<PathBuf> {
    let var = |name| env::var_os(name).filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = var("HOME").or_else(|| var("USERPROFILE"));
    #[cfg(unix)]
    let home = var("HOME");
    home.map(PathBuf::from).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))
}

pub fn expand_tilde(p: &str) -> io::Result<PathBuf> {
    let rest = p.strip_prefix("~/").or_else(|| if cfg!(windows) { p.strip_prefix("~\\") } else { None });
    match rest {
        Some(rest) => Ok(home()?.join(rest)),
        None => Ok(Path::new(p).to_path_buf()),
    }
}

/// An absolute, symlink-free path. On Windows `canonicalize` returns `\\?\C:\…`; the prefix
/// is dropped when the plain form means the same, so the config stays readable.
pub fn canonical(p: &Path) -> io::Result<PathBuf> {
    let c = fs::canonicalize(p)?;
    #[cfg(windows)]
    if let Some(plain) = c.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        let b = plain.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && plain.len() < 260 {
            return Ok(PathBuf::from(plain));
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("8h").unwrap(), Duration::from_secs(28800));
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(45));
        assert!(parse_duration("").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("m").is_err());
    }

    #[test]
    fn config_round_trip_and_defaults() {
        let c: Config = toml::from_str("[[identity]]\nfile='~/x'\nrefs=['ab']\n").unwrap();
        assert_eq!(c.identities[0].file, "~/x");
        assert_eq!(c.agent.idle_timeout, "15m");
        let again: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(again.identities[0].refs, ["ab"]);
    }
}
