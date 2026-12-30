//! Client side of the socket protocol, shared by the CLI and the plugin.

use std::io::{self, ErrorKind};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::protocol::{self, ErrorBody, Response, Status, WireStanza};
use crate::{config, sys};

pub const UNLOCK_ATTEMPTS: usize = 3;

/// A daemon answers `hello` at once; anything slower is not a daemon (a squatter that
/// accepts and never replies must not hang the client).
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Connection {
    stream: sys::Stream,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Agent(ErrorBody),
    Protocol(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Agent(e) => write!(f, "{}", e.message),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl Error {
    pub fn cancelled(message: &str) -> Self {
        Error::Agent(ErrorBody { code: "cancelled".into(), message: message.into() })
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Agent(e) => Some(&e.code),
            _ => None,
        }
    }
}

impl Connection {
    /// Connects without starting a daemon (`status` must be side-effect free).
    pub fn connect() -> Result<Self, Error> {
        Self::connect_to(config::socket_path()?)
    }

    pub fn connect_to(path: PathBuf) -> Result<Self, Error> {
        let stream = sys::connect(&path)?;
        // Mirror of the daemon's check: never talk to a socket owned by someone else.
        if !sys::peer_is_us(&stream)? {
            return Err(Error::Protocol("socket is served by another user".into()));
        }
        stream.set_read_timeout(Some(HELLO_TIMEOUT))?;
        let mut c = Connection { stream };
        match c.call(serde_json::json!({"type": "hello", "version": protocol::VERSION}))? {
            Response::Hello { version, .. } if version == protocol::VERSION => {
                // `wait` legitimately blocks for minutes.
                c.stream.set_read_timeout(None)?;
                Ok(c)
            }
            other => Err(Error::Protocol(format!("unexpected hello reply {other:?}"))),
        }
    }

    /// DMN-1: connects, starting a detached daemon first when none is running.
    pub fn connect_or_start() -> Result<Self, Error> {
        match Self::connect() {
            Ok(c) => return Ok(c),
            Err(Error::Io(e)) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {}
            Err(e) => return Err(e),
        }
        start_daemon()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match Self::connect() {
                Ok(c) => return Ok(c),
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(e),
            }
        }
    }

    fn call(&mut self, req: serde_json::Value) -> Result<Response, Error> {
        self.send(&serde_json::to_vec(&req).map_err(io::Error::other)?)
    }

    fn send(&mut self, payload: &[u8]) -> Result<Response, Error> {
        protocol::write_frame(&mut self.stream, payload)?;
        let frame = protocol::read_frame(&mut self.stream)?;
        match serde_json::from_slice(&frame).map_err(|e| Error::Protocol(e.to_string()))? {
            Response::Error { error } => Err(Error::Agent(error)),
            r => Ok(r),
        }
    }

    pub fn status(&mut self) -> Result<Status, Error> {
        match self.call(serde_json::json!({"type": "status"}))? {
            Response::Status(s) => Ok(s),
            r => Err(Error::Protocol(format!("unexpected reply {r:?}"))),
        }
    }

    pub fn lock(&mut self) -> Result<(), Error> {
        self.call(serde_json::json!({"type": "lock"})).map(|_| ())
    }

    pub fn stop(&mut self) -> Result<(), Error> {
        // The daemon may exit before the reply is flushed; that is success.
        match self.call(serde_json::json!({"type": "stop"})) {
            Ok(_) | Err(Error::Io(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// With `epoch`, the agent refuses (`cancelled`) if it was locked or unlocked since.
    pub fn unlock(
        &mut self,
        passphrase: &SecretString,
        timeout_s: Option<u64>,
        epoch: Option<u64>,
    ) -> Result<(), Error> {
        self.send(&unlock_request(passphrase, timeout_s, epoch)?).map(|_| ())
    }

    /// Claims the prompt for as long as this connection lives; `Ok(false)` when another
    /// client holds it.
    pub fn claim(&mut self) -> Result<bool, Error> {
        match self.call(serde_json::json!({"type": "claim"})) {
            Ok(_) => Ok(true),
            Err(e) if e.code() == Some("busy") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Blocks until the lock epoch moves past `epoch` (returns `(true, locked)`), or until
    /// the timeout or, without the claim, until nobody holds it (`(false, locked)`).
    pub fn wait(&mut self, epoch: u64, timeout_s: Option<u64>) -> Result<(bool, bool), Error> {
        match self.call(serde_json::json!({"type": "wait", "epoch": epoch, "timeout_s": timeout_s}))? {
            Response::Waited { changed, locked, .. } => Ok((changed, locked)),
            r => Err(Error::Protocol(format!("unexpected reply {r:?}"))),
        }
    }

    /// A handle that can hang up this connection from another thread, ending a `wait`.
    pub fn hangup_handle(&self) -> io::Result<sys::Stream> {
        self.stream.try_clone()
    }

    /// Returns the 16-byte file key for one file's stanzas.
    pub fn unwrap(&mut self, refs: &[String], stanzas: Vec<WireStanza>) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self.call(serde_json::json!({"type": "unwrap", "refs": refs, "stanzas": stanzas}))? {
            Response::FileKey { file_key } => {
                B64.decode(file_key.as_bytes()).map(Zeroizing::new).map_err(|e| Error::Protocol(e.to_string()))
            }
            r => Err(Error::Protocol(format!("unexpected reply {r:?}"))),
        }
    }

    /// UNL-4: asks for the passphrase up to three times while the agent says it's wrong.
    pub fn unlock_with_prompt(
        &mut self,
        timeout_s: Option<u64>,
        epoch: Option<u64>,
        mut prompt: impl FnMut(Option<&str>) -> io::Result<SecretString>,
    ) -> Result<(), Error> {
        let mut note = None;
        for _ in 0..UNLOCK_ATTEMPTS {
            let pass = prompt(note)?;
            match self.unlock(&pass, timeout_s, epoch) {
                Err(e) if e.code() == Some("bad_passphrase") => note = Some("Wrong passphrase, try again."),
                r => return r,
            }
        }
        Err(Error::Agent(ErrorBody {
            code: "bad_passphrase".into(),
            message: format!("wrong passphrase ({UNLOCK_ATTEMPTS} attempts)"),
        }))
    }
}

/// SEC-3: the passphrase goes from the caller's secret straight into one zeroized buffer, large
/// enough to never be reallocated, which would leave a copy behind. `json!` would make another.
fn unlock_request(
    passphrase: &SecretString,
    timeout_s: Option<u64>,
    epoch: Option<u64>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    #[derive(serde::Serialize)]
    struct Unlock<'a> {
        r#type: &'a str,
        passphrase: &'a str,
        timeout_s: Option<u64>,
        epoch: Option<u64>,
    }
    let passphrase = passphrase.expose_secret();
    // JSON escapes a byte into at most six (`\u0001`); the rest takes under 128.
    let mut out = Zeroizing::new(Vec::with_capacity(128 + 6 * passphrase.len()));
    serde_json::to_writer(&mut *out, &Unlock { r#type: "unlock", passphrase, timeout_s, epoch })?;
    Ok(out)
}

/// Starts a detached daemon. A config it would refuse to start with is reported here: its own
/// stderr is discarded.
pub fn start_daemon() -> io::Result<()> {
    config::Config::load().map_err(|e| io::Error::new(e.kind(), format!("config: {e}")))?;
    spawn_daemon()
}

/// Starts `age-agent daemon --foreground` detached from the caller's terminal and process group.
#[cfg(unix)]
fn spawn_daemon() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    Command::new(sibling_binary("age-agent")?)
        .args(["daemon", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| ())
}

/// Starts `age-agent daemon --foreground` with no console window, in its own process group
/// (so the caller's Ctrl-C does not reach it) and, where the caller's job allows, outside
/// the caller's job (so closing a terminal that kills its job does not take it along).
#[cfg(windows)]
fn spawn_daemon() -> io::Result<()> {
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = sibling_binary("age-agent")?;
    // The daemon outlives the caller: don't pin the caller's working directory.
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    let args = ["daemon", "--foreground"];
    sys::spawn_detached(&exe, &args, &dir, flags | CREATE_BREAKAWAY_FROM_JOB)
        // Access denied: the caller's job forbids breakaway.
        .or_else(|_| sys::spawn_detached(&exe, &args, &dir, flags))
}

/// The daemon binary is looked up next to the running executable, never via the caller's PATH.
pub fn sibling_binary(name: &str) -> io::Result<PathBuf> {
    let me = std::env::current_exe()?;
    let path = me.with_file_name(name).with_extension(std::env::consts::EXE_EXTENSION);
    if path.exists() {
        Ok(path)
    } else {
        Err(io::Error::new(ErrorKind::NotFound, format!("{} not found next to {}", name, me.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_request_never_reallocates() {
        for pass in ["", "plain", "quo\"te \\ \n é", &"\u{1}".repeat(500)] {
            let secret = SecretString::from(pass.to_owned());
            let out = unlock_request(&secret, Some(u64::MAX), Some(u64::MAX)).unwrap();
            assert_eq!(out.capacity(), 128 + 6 * pass.len(), "grown: {}", out.len());
            match protocol::parse_request(&out).unwrap() {
                protocol::Request::Unlock { passphrase, timeout_s, epoch } => {
                    assert_eq!(passphrase.expose_secret(), pass);
                    assert_eq!((timeout_s, epoch), (Some(u64::MAX), Some(u64::MAX)));
                }
                _ => panic!("not an unlock request"),
            }
        }
    }
}
