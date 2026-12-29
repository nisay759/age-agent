//! Identities added while the agent is unlocked: `setup` locks a running agent, and a daemon
//! asked for an identity that the config gained since the unlock answers `stale`.
#![cfg(unix)]

mod common;

use std::os::unix::net::UnixListener;
use std::process::{Output, Stdio};
use std::{fs, thread};

use age::secrecy::ExposeSecret;
use age_agent::protocol::{self, WireStanza};
use age_agent::stub;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use common::*;

const LOCKED_LINE: &str = "locked the running agent; it loads the new identities on next use";
const STALE: &str = "the agent was unlocked before this identity was added; run `age-agent lock` and try again";

/// Runs its arguments on a new pseudo-terminal and types the passphrase (argv[1]) at each
/// prompt. Prints what the terminal showed and exits like the command.
const ON_A_TERMINAL: &str = r#"
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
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
        answered += 1
        os.write(fd, sys.argv[1].encode() + b"\n")
sys.stdout.buffer.write(shown)
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"#;

fn on_a_terminal(env: &Env, args: &[&str]) -> String {
    let mut c = env.command("python3");
    c.args(["-I", "-c", ON_A_TERMINAL, PASSPHRASE, AGE_AGENT]).args(args);
    let out = c.stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn age_agent(env: &Env, args: &[&str]) -> Output {
    env.command(AGE_AGENT).args(args).stdin(Stdio::null()).output().unwrap()
}

fn write_file(env: &Env, name: &str, data: &[u8]) -> String {
    let f = env.root.join(name);
    fs::write(&f, data).unwrap();
    f.display().to_string()
}

fn decrypt(env: &Env, client: &str, file: &str) -> Output {
    env.client(&[client, "-d", "-i", env.stubs_file().to_str().unwrap(), file]).output().unwrap()
}

/// A plain identity file, so that `setup` needs no terminal.
fn plain_identities(env: &Env) -> String {
    write_file(env, "plain-identities", format!("{}\n", env.secret_key).as_bytes())
}

fn wire(recipient: &dyn age::Recipient) -> Vec<WireStanza> {
    let key = age_core::format::FileKey::new(Box::new([5; 16]));
    let to_wire = |s: age_core::format::Stanza| WireStanza { kind: s.tag, args: s.args, body: B64.encode(&s.body) };
    recipient.wrap_file_key(&key).unwrap().0.into_iter().map(to_wire).collect()
}

/// Serves `env`'s socket: answers `hello`, `status` (unlocked), and an error to all else.
fn fake_daemon(env: &Env, code: &'static str, message: &'static str) {
    fs::create_dir_all(env.sock().parent().unwrap()).unwrap();
    let listener = UnixListener::bind(env.sock()).unwrap();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            while let Ok(frame) = protocol::read_frame(&mut s) {
                let req: serde_json::Value = serde_json::from_slice(&frame).unwrap();
                let reply = match req["type"].as_str().unwrap() {
                    "hello" => serde_json::json!({"version": protocol::VERSION, "daemon_version": "99.0.0"}),
                    "status" => serde_json::json!({"locked": false, "recipients": []}),
                    _ => serde_json::json!({"error": {"code": code, "message": message}}),
                };
                protocol::write_frame(&mut s, &serde_json::to_vec(&reply).unwrap()).unwrap();
            }
        }
    });
}

/// Migrating to post-quantum keys: a key is added to the passphrase-encrypted file of an
/// unlocked agent, then `setup --force` runs.
#[test]
fn setup_force_makes_an_unlocked_agent_load_the_new_identity() {
    if !have("age") || !have("rage") || !have("python3") {
        return;
    }
    let env = Env::new("stale-setup");
    let id_file = env.home.join("identities").display().to_string();
    fs::remove_file(env.stubs_file()).unwrap();
    assert!(!on_a_terminal(&env, &["setup", &id_file]).contains(LOCKED_LINE), "no daemon to lock");
    on_a_terminal(&env, &["unlock"]);
    let classic = write_file(&env, "classic.age", &env.ciphertext(b"classic"));
    for client in ["age", "rage"] {
        assert_eq!(ok_stdout(decrypt(&env, client, &classic)), "classic");
    }

    let pq = age::pq::Identity::generate();
    let text = format!("{}\n{}\n", env.secret_key, pq.to_string().expose_secret());
    env.write_identities(&text);
    let shown = on_a_terminal(&env, &["setup", "--force", &id_file]);
    assert_eq!(shown.matches(LOCKED_LINE).count(), 1, "{shown}");
    assert_eq!(fs::read_to_string(env.stubs_file()).unwrap().matches("\nAGE-PLUGIN-AGENT-1").count(), 2);
    assert!(env.connect().status().unwrap().locked, "setup must not unlock");

    let post = write_file(&env, "pq.age", &encrypt_to(&pq.to_public(), b"post-quantum"));
    assert_eq!(env.prompts(), 0);
    for client in ["age", "rage"] {
        assert_eq!(ok_stdout(decrypt(&env, client, &post)), "post-quantum");
        assert_eq!(ok_stdout(decrypt(&env, client, &classic)), "classic");
    }
    assert_eq!(env.prompts(), 1);
}

#[test]
fn setup_leaves_an_absent_or_locked_daemon_alone() {
    let env = Env::new("stale-idle");
    let plain = plain_identities(&env);
    let out = age_agent(&env, &["setup", "--force", &plain]);
    assert!(out.stderr.is_empty(), "{out:?}");
    assert!(!ok_stdout(out).contains(LOCKED_LINE));
    assert!(!env.sock().exists(), "setup must not start a daemon");

    let _d = env.spawn_daemon();
    let epoch = env.connect().status().unwrap().epoch;
    let out = age_agent(&env, &["setup", "--force", &plain]);
    assert!(out.stderr.is_empty(), "{out:?}");
    assert!(!ok_stdout(out).contains(LOCKED_LINE));
    let st = env.connect().status().unwrap();
    assert!(st.locked && st.epoch == epoch);
}

#[test]
fn setup_succeeds_with_a_warning_when_the_lock_fails() {
    let env = Env::new("stale-lockfail");
    fake_daemon(&env, "internal", "out of order");
    let out = age_agent(&env, &["setup", "--force", &plain_identities(&env)]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("warning") && err.contains("out of order") && err.contains("run `age-agent lock`"), "{err}");
    assert!(!ok_stdout(out).contains(LOCKED_LINE));
}

#[test]
fn an_identity_added_to_the_config_since_the_unlock_is_stale() {
    let env = Env::new("stale-config");
    let _d = env.spawn_daemon();
    // Listed when the agent is unlocked, but in no identity file: never `stale`.
    let config = env.cfg_home.join("age-agent/config.toml");
    let hex = |s: &str| stub::ref_hex(&stub::decode(s).unwrap());
    let classic_ref = hex(&env.stub);
    let orphan = stub::ref_hex(&stub::reference("age1orphan"));
    let with_refs = |refs: &[&str]| {
        let cfg = fs::read_to_string(&config).unwrap();
        let (start, end) = (cfg.find("refs = ").unwrap(), cfg.find("\n[prompt]").unwrap());
        fs::write(&config, format!("{}refs = {refs:?}{}", &cfg[..start], &cfg[end..])).unwrap();
    };
    with_refs(&[&classic_ref, &orphan]);
    let mut c = env.connect();
    c.unlock(&env.secret(), None, None).unwrap();

    let pq = age::pq::Identity::generate();
    let recipient = pq.to_public();
    let pq_stub = stub::encode(&stub::reference(&recipient.to_string()));
    let pq_ref = hex(&pq_stub);
    let (classic, post) = (wire(&env.recipient), wire(&recipient));
    let mut code = |refs: &[&str], stanzas: &[WireStanza]| {
        let refs: Vec<_> = refs.iter().map(|r| r.to_string()).collect();
        c.unwrap(&refs, stanzas.to_vec()).err().map(|e| (e.code().unwrap().to_owned(), e.to_string()))
    };
    assert_eq!(code(&[&pq_ref], &post).unwrap().0, "no_match", "nobody provides it yet");

    env.write_identities(&format!("{}\n{}\n", env.secret_key, pq.to_string().expose_secret()));
    with_refs(&[&classic_ref, &orphan, &pq_ref]);
    let stale = Some(("stale".to_owned(), STALE.to_owned()));
    assert_eq!(code(&[&pq_ref], &post), stale);
    assert_eq!(code(&[&classic_ref, &pq_ref], &post), stale);
    // What the session holds still works, and other misses stay `no_match`.
    assert_eq!(code(&[&classic_ref, &pq_ref], &classic), None);
    assert_eq!(code(&[&classic_ref], &post).unwrap().0, "no_match");
    assert_eq!(code(&[&orphan], &post).unwrap().0, "no_match");
    let unknown = stub::ref_hex(&stub::reference("age1unknown"));
    assert_eq!(code(&[&unknown], &post).unwrap().0, "no_match");
    // An unreadable config is no reason to fail differently.
    let good = fs::read_to_string(&config).unwrap();
    fs::write(&config, "not toml").unwrap();
    assert_eq!(code(&[&pq_ref], &post).unwrap().0, "no_match");
    fs::write(&config, good).unwrap();

    if have("age") && have("rage") {
        fs::write(env.stubs_file(), format!("{}\n{pq_stub}\n", env.stub)).unwrap();
        let f = write_file(&env, "pq.age", &encrypt_to(&recipient, b"post-quantum"));
        for client in ["age", "rage"] {
            let out = decrypt(&env, client, &f);
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(!out.status.success() && err.contains(STALE), "{client}: {err}");
        }
    }
    assert_eq!(env.prompts(), 0);

    // The advice in the message works.
    assert!(age_agent(&env, &["lock"]).status.success());
    c.unlock(&env.secret(), None, None).unwrap();
    assert!(c.unwrap(&[pq_ref], post).is_ok());
}

/// Error codes are open-ended: a plugin shows the message of a code it does not know. That is
/// how a plugin older than `stale` handles it, since the plugin has no case for that code.
#[test]
fn an_unknown_error_code_is_still_readable() {
    if !have("age") || !have("rage") {
        return;
    }
    let env = Env::new("stale-unknown-code");
    fake_daemon(&env, "code_from_the_future", "a readable explanation");
    let f = write_file(&env, "classic.age", &env.ciphertext(b"classic"));
    for client in ["age", "rage"] {
        let out = decrypt(&env, client, &f);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains("age-agent: a readable explanation"), "{client}: {err}");
    }
}
