//! Shared fixtures: an isolated HOME/XDG tree, an encrypted identity, a fake pinentry.
#![allow(dead_code)]
#![allow(deprecated)] // classic X25519 recipients must keep working

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use std::{fs, iter, thread};

use age::secrecy::{ExposeSecret, SecretString};
use age::{Decryptor, Encryptor, pq, x25519};
use age_agent::client::Connection;
use age_agent::stub;

pub const PASSPHRASE: &str = "correct horse battery staple";
pub const AGE_AGENT: &str = env!("CARGO_BIN_EXE_age-agent");

pub struct Env {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cfg_home: PathBuf,
    pub run: PathBuf,
    /// Fake pinentry fixtures live outside HOME/run so scans for secrets don't see them.
    pub fixtures: PathBuf,
    pub secret_key: String,
    pub recipient: x25519::Recipient,
    pub stub: String,
    /// The post-quantum identity next to the classic one in the identity file; `None` in an
    /// `Env::new`, whose file is classic only, as before PQ support.
    pub pq: Option<PqIdentity>,
    pub pass_file: PathBuf,
    pub pinentry_log: PathBuf,
}

pub struct PqIdentity {
    pub secret_key: String,
    pub recipient: pq::Recipient,
    pub stub: String,
}

impl Env {
    /// An identity file with one classic identity.
    pub fn new(name: &str) -> Env {
        Self::build(name, false)
    }

    /// An identity file with a classic and a post-quantum identity.
    pub fn mixed(name: &str) -> Env {
        Self::build(name, true)
    }

    fn build(name: &str, with_pq: bool) -> Env {
        // Not under target/: some sandbox filesystems let connect() succeed on dead socket files.
        let root = std::env::temp_dir().join(format!("age-agent-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (home, run, fixtures) = (root.join("home"), root.join("run"), root.join("fixtures"));
        let cfg_home = home.join(".config");
        for d in [&home, &cfg_home, &run, &fixtures] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();

        let id = x25519::Identity::generate();
        let secret_key = id.to_string().expose_secret().to_owned();
        let recipient = id.to_public();
        let pq = with_pq.then(|| {
            let id = pq::Identity::generate();
            let recipient = id.to_public();
            let stub = stub::encode(&stub::reference(&recipient.to_string()));
            PqIdentity { secret_key: id.to_string().expose_secret().to_owned(), recipient, stub }
        });
        let id_file = home.join("identities");
        let mut text = format!("{secret_key}\n");
        if let Some(p) = &pq {
            text += &format!("# post-quantum\n{}\n", p.secret_key);
        }
        write_encrypted(&id_file, &text, PASSPHRASE);

        let reference = stub::reference(&recipient.to_string());
        let pass_file = fixtures.join("pass.txt");
        let pinentry_log = fixtures.join("pinentry.log");
        fs::write(&pass_file, PASSPHRASE).unwrap();
        fs::write(fixtures.join("delay"), "0").unwrap();
        let pe = fixtures.join("pinentry");
        fs::write(
            &pe,
            format!(
                "#!/bin/sh\necho 'OK ready'\nwhile read -r l; do case \"$l\" in\n GETPIN) echo getpin >> {log}; sleep \"$(cat {delay})\" </dev/null >/dev/null 2>&1; echo \"D $(cat {pass})\"; echo OK;;\n BYE) echo OK; exit 0;;\n *) echo OK;; esac; done\n",
                log = pinentry_log.display(),
                pass = pass_file.display(),
                delay = fixtures.join("delay").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&pe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(cfg_home.join("age-agent")).unwrap();
        fs::write(
            cfg_home.join("age-agent/config.toml"),
            format!(
                "[[identity]]\nfile = '{}'\nrefs = ['{}']\n[prompt]\nmode = 'pinentry'\npinentry = '{}'\n",
                id_file.display(),
                stub::ref_hex(&reference),
                pe.display()
            ),
        )
        .unwrap();
        let stub = stub::encode(&reference);
        let mut stubs = format!("# recipient: {recipient}\n{stub}\n");
        if let Some(p) = &pq {
            stubs += &format!("# recipient: {}\n{}\n", p.recipient, p.stub);
        }
        fs::write(cfg_home.join("age-agent/identities.txt"), stubs).unwrap();
        Env {
            stub, pq,
            root, home, cfg_home, run, fixtures, secret_key, recipient, pass_file, pinentry_log,
        }
    }

    /// The plugin identity file `setup` would have written.
    pub fn stubs_file(&self) -> PathBuf {
        self.cfg_home.join("age-agent/identities.txt")
    }

    /// Replaces the contents of the passphrase-encrypted identity file.
    pub fn write_identities(&self, text: &str) {
        write_encrypted(&self.home.join("identities"), text, PASSPHRASE);
    }

    pub fn set_prompt_mode(&self, mode: &str) {
        let p = self.cfg_home.join("age-agent/config.toml");
        let cfg = fs::read_to_string(&p).unwrap();
        let start = cfg.find("mode = '").unwrap();
        let end = start + cfg[start..].find('\n').unwrap();
        fs::write(&p, format!("{}mode = '{mode}'{}", &cfg[..start], &cfg[end..])).unwrap();
    }

    pub fn append_config(&self, toml: &str) {
        let p = self.cfg_home.join("age-agent/config.toml");
        let cfg = fs::read_to_string(&p).unwrap();
        fs::write(&p, cfg + toml).unwrap();
    }

    /// Seconds the fake pinentry waits before answering.
    pub fn set_pinentry_delay(&self, secs: u32) {
        fs::write(self.fixtures.join("delay"), secs.to_string()).unwrap();
    }

    pub fn prompts(&self) -> usize {
        fs::read_to_string(&self.pinentry_log).map(|s| s.lines().count()).unwrap_or(0)
    }

    /// An age client run the way rofi would: no controlling terminal, stdin closed, with
    /// `age-plugin-agent` on PATH.
    pub fn client(&self, args: &[&str]) -> Command {
        let bin_dir = Path::new(AGE_AGENT).parent().unwrap();
        let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());
        let mut c = self.command("setsid");
        c.arg("-w").args(args).env("PATH", path).stdin(Stdio::null());
        c
    }

    pub fn sock(&self) -> PathBuf {
        self.run.join("age-agent/agent.sock")
    }

    pub fn command(&self, bin: &str) -> Command {
        let mut c = Command::new(bin);
        c.env("HOME", &self.home).env("XDG_CONFIG_HOME", &self.cfg_home).env("XDG_RUNTIME_DIR", &self.run);
        c
    }

    pub fn spawn_daemon(&self) -> DaemonProc {
        self.spawn_daemon_with(&[])
    }

    pub fn spawn_daemon_with(&self, envs: &[(&str, &str)]) -> DaemonProc {
        let stderr = self.root.join("daemon.stderr");
        let child = self
            .command(AGE_AGENT)
            .args(["daemon", "--foreground"])
            .envs(envs.iter().copied())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let d = DaemonProc { child, stderr };
        let t0 = Instant::now();
        while Connection::connect_to(self.sock()).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(5), "daemon did not come up: {}", d.stderr_text());
            thread::sleep(Duration::from_millis(50));
        }
        d
    }

    pub fn connect(&self) -> Connection {
        Connection::connect_to(self.sock()).unwrap()
    }

    pub fn secret(&self) -> SecretString {
        SecretString::from(PASSPHRASE.to_owned())
    }

    /// The PQ recipient of an `Env::mixed`.
    pub fn pq_recipient(&self) -> &pq::Recipient {
        &self.pq.as_ref().expect("Env::mixed").recipient
    }

    pub fn ciphertext(&self, msg: &[u8]) -> Vec<u8> {
        encrypt_to(&self.recipient, msg)
    }
}

/// Runs its arguments on a new pseudo-terminal and types the passphrases (argv[1], one per
/// line) at successive prompts, repeating the last. Prints what the terminal showed and exits
/// like the command.
const ON_A_TERMINAL: &str = r#"
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
typed = sys.argv[1].split("\n")
shown, answered = b"", 0
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    shown += data
    while shown.count(b"Passphrase: ") > answered:
        os.write(fd, typed[min(answered, len(typed) - 1)].encode() + b"\n")
        answered += 1
sys.stdout.buffer.write(shown)
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"#;

/// Runs age-agent on a terminal, typing `passphrases`; stdout is what the terminal showed.
pub fn typing(env: &Env, passphrases: &[&str], args: &[&str]) -> Output {
    let mut c = env.command("python3");
    c.args(["-I", "-c", ON_A_TERMINAL, &passphrases.join("\n"), AGE_AGENT]).args(args);
    c.stdin(Stdio::null()).output().unwrap()
}

/// Like `typing` with the right passphrase, for a command that must succeed.
pub fn on_a_terminal(env: &Env, args: &[&str]) -> String {
    let out = typing(env, &[PASSPHRASE], args);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

pub fn write_encrypted(path: &Path, text: &str, passphrase: &str) {
    let e = Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    let mut buf = Vec::new();
    let mut w = e.wrap_output(&mut buf).unwrap();
    w.write_all(text.as_bytes()).unwrap();
    w.finish().unwrap();
    fs::write(path, buf).unwrap();
}

pub fn encrypt_to(recipient: &dyn age::Recipient, msg: &[u8]) -> Vec<u8> {
    let e = Encryptor::with_recipients(iter::once(recipient)).unwrap();
    let mut buf = Vec::new();
    let mut w = e.wrap_output(&mut buf).unwrap();
    w.write_all(msg).unwrap();
    w.finish().unwrap();
    buf
}

/// Whether a client is installed; tests that need it skip otherwise. With
/// `AGE_AGENT_REQUIRE_CLIENTS=1` a missing client is a failure, so that a green run is known to
/// have exercised the real clients.
pub fn have(bin: &str) -> bool {
    let found = Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !found {
        let required = std::env::var_os("AGE_AGENT_REQUIRE_CLIENTS").is_some_and(|v| !v.is_empty() && v != "0");
        assert!(!required, "{bin} is not installed, and AGE_AGENT_REQUIRE_CLIENTS is set");
        eprintln!("SKIPPED: {bin} not installed");
    }
    found
}

pub fn ok_stdout(out: Output) -> String {
    assert!(out.status.success(), "client failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

impl Drop for Env {
    fn drop(&mut self) {
        // Daemons auto-started by clients are not children of the test; stop them here.
        if let Ok(mut c) = Connection::connect_to(self.sock()) {
            let _ = c.stop();
        }
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

pub struct DaemonProc {
    pub child: Child,
    pub stderr: PathBuf,
}

impl DaemonProc {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn stderr_text(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap_or_default()
    }

    pub fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
}

impl Drop for DaemonProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Decrypts through the real plugin; needs PATH and XDG_* set in this process.
pub fn decrypt_via_plugin(stub_str: &str, ct: &[u8]) -> Result<Vec<u8>, String> {
    let ident: age::plugin::Identity = stub_str.parse().unwrap();
    let plugin = age::plugin::IdentityPluginV1::new("agent", &[ident], age::NoCallbacks).map_err(|e| e.to_string())?;
    let d = Decryptor::new(ct).map_err(|e| e.to_string())?;
    let mut r = d.decrypt(iter::once(&plugin as &dyn age::Identity)).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&p, f),
            Ok(t) if t.is_file() => f(&p),
            _ => {}
        }
    }
}
