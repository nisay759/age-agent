//! Unlocks overlapped by a lock or by `setup`, made deterministic by a config loader that stops
//! the first unlock right after it has read the config.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};

use age::secrecy::{ExposeSecret, SecretString};
use age_agent::config::{Config, IdentityEntry};
use age_agent::daemon::Daemon;
use age_agent::protocol::{Request, Response, Status};
use age_agent::stub;

struct Loader {
    config: Mutex<Option<Config>>,
    pause: AtomicBool,
    /// Met twice: when the paused unlock has read the config, and to let it go on.
    barrier: Barrier,
}

impl Loader {
    const fn new() -> Self {
        Self { config: Mutex::new(None), pause: AtomicBool::new(true), barrier: Barrier::new(2) }
    }

    fn load(&self) -> std::io::Result<Config> {
        let config = self.config.lock().unwrap().clone().unwrap();
        if self.pause.swap(false, Ordering::SeqCst) {
            self.barrier.wait();
            self.barrier.wait();
        }
        Ok(config)
    }
}

/// A daemon (never serving a socket) on a loader of its own.
macro_rules! daemon {
    ($config:expr) => {{
        static LOADER: Loader = Loader::new();
        *LOADER.config.lock().unwrap() = Some($config);
        (Arc::new(Daemon::new(PathBuf::from("unused"), || LOADER.load())), &LOADER)
    }};
}

/// A config with one new plain identity, and its recipient.
fn identity(name: &str) -> (Config, String) {
    let id = age::pq::Identity::generate();
    let recipient = id.to_public().to_string();
    let file = std::env::temp_dir().join(format!("age-agent-race-{}-{name}", std::process::id()));
    std::fs::write(&file, id.to_string().expose_secret()).unwrap();
    let refs = vec![stub::ref_hex(&stub::reference(&recipient))];
    let entry = IdentityEntry { file: file.display().to_string(), refs };
    (Config { identities: vec![entry], ..Config::default() }, recipient)
}

fn remove(config: &Config) {
    let _ = std::fs::remove_file(&config.identities[0].file);
}

fn unlock(daemon: &Arc<Daemon>, epoch: Option<u64>) -> JoinHandle<Response> {
    let d = daemon.clone();
    let passphrase = SecretString::from("unused".to_owned());
    thread::spawn(move || d.handle(Request::Unlock { passphrase, timeout_s: None, epoch }))
}

fn status(d: &Daemon) -> Status {
    d.status(std::time::Instant::now())
}

fn code(r: Response) -> String {
    match r {
        Response::Error { error } => error.code,
        r => format!("{r:?}"),
    }
}

/// LCK-1: whether or not the client sent an epoch.
#[test]
fn a_lock_during_an_unlock_wins() {
    let (config, _) = identity("lock");
    let (d, loader) = daemon!(config.clone());
    for epoch in [None, Some(())] {
        loader.pause.store(true, Ordering::SeqCst);
        let pending = unlock(&d, epoch.map(|()| status(&d).epoch));
        loader.barrier.wait();
        assert_eq!(d.handle(Request::Lock), Response::ok());
        loader.barrier.wait();
        assert_eq!(code(pending.join().unwrap()), "cancelled", "{epoch:?}");
        assert!(status(&d).locked, "{epoch:?}");
    }
    assert_eq!(unlock(&d, None).join().unwrap(), Response::ok());
    remove(&config);
}

/// Only a lock cancels an unlock without an epoch: another unlock does not.
#[test]
fn concurrent_unlocks_without_an_epoch_both_succeed() {
    let (config, _) = identity("twice");
    let (d, loader) = daemon!(config.clone());
    let first = unlock(&d, None);
    loader.barrier.wait();
    let second = unlock(&d, None);
    thread::sleep(std::time::Duration::from_millis(200)); // let it queue behind the first
    loader.barrier.wait();
    assert_eq!(first.join().unwrap(), Response::ok());
    assert_eq!(second.join().unwrap(), Response::ok());
    remove(&config);
}

/// SET-2: `setup` finds the agent locked, so it sends no lock; the pending unlock must notice
/// the new config by itself.
#[test]
fn an_unlock_overlapped_by_setup_loads_the_new_identities() {
    let ((old, _), (new, recipient)) = (identity("old"), identity("new"));
    let (d, loader) = daemon!(old.clone());
    let epoch = status(&d).epoch;
    let pending = unlock(&d, Some(epoch));
    loader.barrier.wait();
    *loader.config.lock().unwrap() = Some(new.clone());
    assert!(status(&d).locked);
    loader.barrier.wait();
    assert_eq!(pending.join().unwrap(), Response::ok());
    assert_eq!(status(&d).recipients, [recipient]);
    remove(&old);
    remove(&new);
}
