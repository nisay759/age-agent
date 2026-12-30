//! The long-running daemon: holds unlocked identities and unwraps stanzas on request.

use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use age::{DecryptError, Identity};
use age_core::format::{FileKey, Stanza};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::config::{self, Config};
use crate::identities::{self, LoadError, Loaded};
use crate::protocol::{self, Request, Response, Status};
use crate::{stub, sys};

const TICK: Duration = Duration::from_millis(250);
const CONN_READ_TIMEOUT: Duration = Duration::from_secs(300);
const STALE: &str = "the agent was unlocked before this identity was added; run `age-agent lock` and try again";

/// Unlocked identities plus the clocks that decide when they are wiped (LCK-2).
pub struct Session {
    identities: Vec<Loaded>,
    unlocked_at: Instant,
    last_used: Instant,
    idle: Duration,
    max_lifetime: Duration,
    locked: Option<sys::LockedRegion>,
}

impl Session {
    /// `identities` is locked in place and never reallocated: growing or shrinking it would
    /// move the keys and leave an unzeroized copy outside the locked region.
    pub fn new(identities: Vec<Loaded>, now: Instant, idle: Duration, max_lifetime: Duration) -> Self {
        let locked = sys::LockedRegion::new(&identities);
        if locked.is_none() && !identities.is_empty() {
            eprintln!("age-agent: warning: could not lock memory (raise RLIMIT_MEMLOCK); secrets may reach swap");
        }
        Self { identities, unlocked_at: now, last_used: now, idle, max_lifetime, locked }
    }

    /// Time left before the idle timeout; `None` when there is none.
    pub fn idle_left(&self, now: Instant) -> Option<Duration> {
        (!self.idle.is_zero()).then(|| self.idle.saturating_sub(now.duration_since(self.last_used)))
    }

    pub fn lifetime_left(&self, now: Instant) -> Option<Duration> {
        (!self.max_lifetime.is_zero()).then(|| self.max_lifetime.saturating_sub(now.duration_since(self.unlocked_at)))
    }

    pub fn memory_locked(&self) -> bool {
        self.locked.is_some()
    }

    pub fn expired(&self, now: Instant) -> bool {
        self.idle_left(now) == Some(Duration::ZERO) || self.lifetime_left(now) == Some(Duration::ZERO)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Zeroize first (each identity wipes itself on drop); the page lock is released after.
        self.identities.clear();
        self.locked = None;
    }
}

/// Everything guarded by the daemon's one state lock.
pub struct Inner {
    session: Option<Session>,
    /// Bumped on every lock and unlock; waiters and epoch-bound unlocks key off it.
    epoch: u64,
    /// Bumped on every explicit or automatic lock (not on expiry): an unlock that was already
    /// under way when it moved is cancelled, whether or not the client sent an epoch.
    locks: u64,
    /// Whether some connection holds the prompt claim.
    prompting: bool,
    /// The references the config listed at the last unlock; one listed since then is `stale`.
    config_refs: Vec<stub::Ref>,
}

pub struct Daemon {
    state: Mutex<Inner>,
    changed: Condvar,
    /// Serializes unlocks so concurrent clients don't run scrypt in parallel.
    unlock_gate: Mutex<()>,
    load_config: fn() -> io::Result<Config>,
    socket: PathBuf,
}

impl Daemon {
    pub fn new(socket: PathBuf, load_config: fn() -> io::Result<Config>) -> Self {
        let inner = Inner { session: None, epoch: 0, locks: 0, prompting: false, config_refs: vec![] };
        Self { state: Mutex::new(inner), changed: Condvar::new(), unlock_gate: Mutex::new(()), load_config, socket }
    }

    /// The socket path or pipe name this daemon serves.
    pub fn endpoint(&self) -> &std::path::Path {
        &self.socket
    }

    fn state(&self) -> MutexGuard<'_, Inner> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_session(&self, inner: &mut Inner, session: Option<Session>) {
        inner.session = session; // dropping the old session zeroizes it
        inner.epoch += 1;
        self.changed.notify_all();
    }

    /// LCK-1: wipes every identity and, through the epoch, cancels pending prompts. Locking
    /// an already locked agent still bumps the epoch, so `lock` always cancels prompts.
    pub fn lock(&self) {
        let mut inner = self.state();
        inner.locks += 1;
        self.set_session(&mut inner, None);
    }

    pub fn expire_if_due(&self, now: Instant) {
        let mut inner = self.state();
        if inner.session.as_ref().is_some_and(|s| s.expired(now)) {
            self.set_session(&mut inner, None);
        }
    }

    fn claim(&self) -> bool {
        let mut inner = self.state();
        !std::mem::replace(&mut inner.prompting, true)
    }

    fn release_claim(&self) {
        self.state().prompting = false;
        self.changed.notify_all();
    }

    /// Blocks until the epoch moves past `epoch`, the timeout, or the peer hangs up (`None`).
    /// Without the claim, it also returns once nobody holds it.
    fn wait(&self, stream: &sys::Stream, epoch: u64, claimed: bool, timeout: Duration) -> Option<Response> {
        let deadline = Instant::now() + timeout.min(protocol::MAX_WAIT);
        let mut inner = self.state();
        let changed = loop {
            if inner.epoch != epoch {
                break true;
            }
            let now = Instant::now();
            if now >= deadline || (!claimed && !inner.prompting) {
                break false;
            }
            let slice = (deadline - now).min(Duration::from_millis(500));
            inner = self.changed.wait_timeout(inner, slice).unwrap_or_else(|e| e.into_inner()).0;
            if sys::peer_hung_up(stream) {
                return None;
            }
        };
        Some(Response::Waited { changed, locked: inner.session.is_none(), epoch: inner.epoch })
    }

    pub fn handle(&self, req: Request) -> Response {
        match req {
            Request::Hello { .. } | Request::Wait { .. } | Request::Claim => unreachable!("handled per connection"),
            Request::Status => Response::Status(self.status(Instant::now())),
            Request::Lock => {
                self.lock();
                Response::ok()
            }
            Request::Stop => {
                self.lock();
                // Exit after the reply has had time to flush.
                let socket = self.socket.clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(100));
                    sys::remove_endpoint(&socket);
                    std::process::exit(0);
                });
                Response::ok()
            }
            Request::Unlock { passphrase, timeout_s, epoch } => self.unlock(&passphrase, timeout_s, epoch),
            Request::Unwrap { refs, stanzas } => self.unwrap(&refs, &stanzas),
        }
    }

    pub fn status(&self, now: Instant) -> Status {
        self.expire_if_due(now);
        let inner = self.state();
        let (epoch, prompting) = (inner.epoch, inner.prompting);
        match inner.session.as_ref() {
            None => Status {
                locked: true,
                recipients: vec![],
                idle_left_s: None,
                lifetime_left_s: None,
                epoch,
                prompting,
                memory_locked: false,
            },
            Some(s) => Status {
                locked: false,
                recipients: s.identities.iter().map(|i| i.recipient.clone()).collect(),
                idle_left_s: s.idle_left(now).map(|d| d.as_secs()),
                lifetime_left_s: s.lifetime_left(now).map(|d| d.as_secs()),
                epoch,
                prompting,
                memory_locked: s.memory_locked(),
            },
        }
    }

    fn unlock(&self, passphrase: &SecretString, timeout_s: Option<u64>, epoch: Option<u64>) -> Response {
        let locks = self.state().locks; // read before queueing behind another unlock
        let _gate = self.unlock_gate.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(resp) = self.try_unlock(passphrase, timeout_s, epoch, locks) {
                return resp;
            }
        }
    }

    /// Loads the identities the config lists and installs them; `None` when `setup` replaced
    /// the config meanwhile.
    fn try_unlock(
        &self,
        passphrase: &SecretString,
        timeout_s: Option<u64>,
        epoch: Option<u64>,
        locks: u64,
    ) -> Option<Response> {
        let cfg = match (self.load_config)() {
            Ok(c) => c,
            Err(e) => return Some(Response::error("internal", format!("config: {e}"))),
        };
        if cfg.identities.is_empty() {
            return Some(Response::error("no_identities", "no identity files configured; run `age-agent setup`"));
        }
        let (idle, max) = match (cfg.idle_timeout(), cfg.max_lifetime()) {
            (Ok(i), Ok(m)) => (timeout_s.map_or(i, Duration::from_secs), m),
            (Err(e), _) | (_, Err(e)) => return Some(Response::error("internal", format!("config: {e}"))),
        };
        let mut paths = Vec::with_capacity(cfg.identities.len());
        for entry in &cfg.identities {
            match config::expand_tilde(&entry.file) {
                Ok(p) => paths.push(p),
                Err(e) => return Some(Response::error("internal", e.to_string())),
            }
        }
        // One exactly-sized allocation for every file (plain files ignore the passphrase).
        let all = match identities::load_all(&paths, Some(passphrase)) {
            Ok(all) => all,
            Err(LoadError::BadPassphrase) => return Some(Response::error("bad_passphrase", "wrong passphrase")),
            Err(e) => return Some(Response::error("internal", e.to_string())),
        };
        if all.is_empty() {
            return Some(Response::error("no_identities", "the configured identity files hold no identities"));
        }
        if let Err(e) = protocol::check_status_fits(all.iter().map(|i| i.recipient.as_str())) {
            return Some(Response::error("internal", e));
        }
        let mut inner = self.state();
        // Checked after the scrypt work, so a lock during either the prompt or the
        // decryption cancels this unlock. Without an epoch, other unlocks do not.
        if inner.locks != locks || epoch.is_some_and(|e| e != inner.epoch) {
            return Some(Response::error("cancelled", "the agent was locked or unlocked while prompting"));
        }
        // SET-2: `setup` writes the config, then locks the agent if it is unlocked. Reading the
        // config again under the state lock leaves no gap: either the new one is seen here, or
        // `setup` sees this session and locks it.
        match (self.load_config)() {
            Ok(now) if now.identities != cfg.identities => return None,
            Ok(_) => {}
            Err(e) => return Some(Response::error("internal", format!("config: {e}"))),
        }
        self.set_session(&mut inner, Some(Session::new(all, Instant::now(), idle, max)));
        inner.config_refs = config_refs(&cfg);
        Some(Response::ok())
    }

    fn unwrap(&self, refs: &[String], stanzas: &[protocol::WireStanza]) -> Response {
        let wanted: Vec<_> = refs.iter().filter_map(|r| stub::ref_from_hex(r)).collect();
        let mut parsed = Vec::with_capacity(stanzas.len());
        for s in stanzas {
            match B64.decode(&s.body) {
                Ok(body) => parsed.push(Stanza { tag: s.kind.clone(), args: s.args.clone(), body }),
                Err(_) => return Response::error("malformed", "stanza body is not base64"),
            }
        }
        let now = Instant::now();
        self.expire_if_due(now);
        let mut inner = self.state();
        let Some(session) = inner.session.as_mut() else {
            return Response::error("locked", "the agent is locked");
        };
        let result = try_identities(&session.identities, &wanted, &parsed);
        // A PQ unwrap expands the seed into the ML-KEM and X25519 private keys on the stack,
        // and this thread may then sit idle for as long as the client stays connected (SEC-1).
        sys::stack_zero();
        match result {
            None => {
                let held = |r: &stub::Ref| session.identities.iter().any(|i| i.reference == *r);
                let mut missing: Vec<_> = wanted.into_iter().filter(|r| !held(r)).collect();
                missing.retain(|r| !inner.config_refs.contains(r));
                drop(inner); // the config is read without holding up other clients
                if self.added_since_unlock(&missing) {
                    return Response::error("stale", STALE);
                }
                Response::error("no_match", "no loaded identity unwraps these stanzas")
            }
            Some(Ok(key)) => {
                session.last_used = now;
                Response::FileKey { file_key: Zeroizing::new(B64.encode(key.expose_secret())) }
            }
            Some(Err(e)) => Response::error("malformed", e.to_string()),
        }
    }

    /// Whether the current config lists one of `missing`: references that the session does not
    /// hold and that the config did not list when it was unlocked. A reference that was listed
    /// then, but that no identity file provided, is not `stale`: a lock would not help.
    fn added_since_unlock(&self, missing: &[stub::Ref]) -> bool {
        !missing.is_empty()
            && (self.load_config)().is_ok_and(|cfg| config_refs(&cfg).iter().any(|r| missing.contains(r)))
    }

    /// LCK-4: wipe, remove the socket, exit.
    pub fn shutdown(&self) -> ! {
        self.lock();
        sys::remove_endpoint(&self.socket);
        std::process::exit(0);
    }

    fn serve_conn(&self, mut stream: sys::Stream) -> io::Result<()> {
        // SEC-4 / SEC-5: peer user check on every connection.
        if !sys::peer_is_us(&stream)? {
            return Ok(());
        }
        stream.set_read_timeout(Some(CONN_READ_TIMEOUT))?;
        let mut claimed = false;
        let result = self.serve_requests(&mut stream, &mut claimed);
        if claimed {
            self.release_claim();
        }
        result
    }

    fn serve_requests(&self, stream: &mut sys::Stream, claimed: &mut bool) -> io::Result<()> {
        let mut greeted = false;
        loop {
            let frame = match protocol::read_frame(stream) {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            let resp = match protocol::parse_request(&frame) {
                Err(e) => Response::error("bad_request", e),
                Ok(Request::Hello { version }) if version == protocol::VERSION => {
                    greeted = true;
                    Response::Hello { version, daemon_version: env!("CARGO_PKG_VERSION").into() }
                }
                Ok(Request::Hello { version }) => {
                    Response::error("version", format!("unsupported protocol version {version}"))
                }
                Ok(_) if !greeted => Response::error("bad_request", "expected hello first"),
                Ok(Request::Claim) if *claimed => Response::ok(),
                Ok(Request::Claim) => match self.claim() {
                    true => {
                        *claimed = true;
                        Response::ok()
                    }
                    false => Response::error("busy", "another client is already prompting"),
                },
                Ok(Request::Wait { epoch, timeout_s }) => {
                    let timeout = timeout_s.map_or(protocol::MAX_WAIT, Duration::from_secs);
                    match self.wait(stream, epoch, *claimed, timeout) {
                        Some(r) => r,
                        None => return Ok(()),
                    }
                }
                Ok(req) => self.handle(req),
            };
            drop(frame);
            let out = Zeroizing::new(serde_json::to_vec(&resp).map_err(io::Error::other)?);
            protocol::write_frame(stream, &out)?;
        }
    }
}

/// The stub references `setup` recorded in the config (SET-2).
fn config_refs(cfg: &Config) -> Vec<stub::Ref> {
    cfg.identities.iter().flat_map(|e| &e.refs).filter_map(|r| stub::ref_from_hex(r)).collect()
}

/// DEC-2: only identities named by the caller's stubs are tried; the first one that unwraps a
/// stanza, or finds a malformed one of its own type, decides. Never inlined, so that the
/// caller's `stack_zero` covers its frame.
#[inline(never)]
fn try_identities(
    identities: &[Loaded],
    wanted: &[stub::Ref],
    stanzas: &[Stanza],
) -> Option<Result<FileKey, DecryptError>> {
    identities.iter().filter(|i| wanted.contains(&i.reference)).find_map(|i| i.identity.unwrap_stanzas(stanzas))
}

/// Exits cleanly on SIGTERM, SIGINT (LCK-4); SIGHUP is ignored.
#[cfg(unix)]
fn on_termination(daemon: Arc<Daemon>) -> io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let mut signals = signal_hook::iterator::Signals::new([SIGTERM, SIGINT, SIGHUP])?;
    thread::spawn(move || {
        for sig in signals.forever() {
            if sig != SIGHUP {
                daemon.shutdown();
            }
        }
    });
    Ok(())
}

/// Exits cleanly on Ctrl-C, Ctrl-Break and console close (LCK-4). Log-off arrives as
/// `WM_ENDSESSION`, handled by the auto-lock window.
#[cfg(windows)]
fn on_termination(daemon: Arc<Daemon>) -> io::Result<()> {
    sys::on_console_ctrl(move || daemon.shutdown());
    Ok(())
}

/// Runs the daemon in this process until stopped.
pub fn run(socket: PathBuf, load_config: fn() -> io::Result<Config>) -> io::Result<()> {
    // LCK-3: without a readable config, whether to watch for screen locks and suspend is
    // unknown. The watchers start only once, so an agent started anyway would stay unwatched.
    let cfg = load_config().map_err(|e| io::Error::new(e.kind(), format!("config: {e}")))?;
    // Harden before the socket exists, so no client can ever talk to a dumpable daemon.
    sys::harden_process();
    let listener = sys::Listener::bind(&socket)?;
    let daemon = Arc::new(Daemon::new(socket, load_config));
    on_termination(daemon.clone())?;
    crate::autolock::spawn(daemon.clone(), cfg.agent.lock_on_screen_lock, cfg.agent.lock_on_suspend);
    let d = daemon.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(TICK);
            d.expire_if_due(Instant::now());
        }
    });

    loop {
        match listener.accept() {
            Ok(conn) => {
                let d = daemon.clone();
                thread::spawn(move || {
                    let _ = d.serve_conn(conn);
                });
            }
            // Never spin on a persistent error (e.g. out of handles).
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn session(idle: u64, max: u64, now: Instant) -> Session {
        Session::new(vec![], now, Duration::from_secs(idle), Duration::from_secs(max))
    }

    #[test]
    fn idle_timeout_on_mocked_clock() {
        let t0 = Instant::now();
        let s = session(900, 28800, t0);
        assert!(!s.expired(t0 + Duration::from_secs(899)));
        assert_eq!(s.idle_left(t0 + Duration::from_secs(100)), Some(Duration::from_secs(800)));
        assert!(s.expired(t0 + Duration::from_secs(900)));
    }

    #[test]
    fn max_lifetime_beats_activity() {
        let t0 = Instant::now();
        let mut s = session(900, 3600, t0);
        s.last_used = t0 + Duration::from_secs(3590);
        assert!(!s.expired(t0 + Duration::from_secs(3599)));
        assert!(s.expired(t0 + Duration::from_secs(3600)));
    }

    #[test]
    fn zero_means_none() {
        let t0 = Instant::now();
        let s = session(0, 0, t0);
        assert_eq!(s.idle_left(t0), None);
        assert!(!s.expired(t0 + Duration::from_secs(10_000_000)));
    }
}
