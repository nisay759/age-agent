//! Post-quantum identities (`AGE-SECRET-KEY-PQ-1`, `mlkem768x25519`) next to classic ones:
//! `setup`, `status` and the socket, then the real `age`, `rage` and `passage`, which do the
//! encrypting themselves. Client tests skip when their client is not installed, and need
//! age 1.3 / rage 0.13 or newer.
#![cfg(unix)]

mod common;

use std::fs;
use std::process::{Command, Output, Stdio};

use age::secrecy::ExposeSecret;
use age_agent::protocol::WireStanza;
use age_agent::stub;
use age_core::format::FileKey;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use common::*;

fn age_agent(env: &Env, args: &[&str]) -> Output {
    env.command(AGE_AGENT).args(args).stdin(Stdio::null()).output().unwrap()
}

/// Encrypts with the real client to every recipient; returns the file's path.
fn encrypt_with(env: &Env, client: &str, recipients: &[&str], msg: &str) -> String {
    let plain = env.root.join("plain");
    let out = env.root.join(format!("{client}-{}.age", recipients.len()));
    fs::write(&plain, msg).unwrap();
    let _ = fs::remove_file(&out);
    let mut c = Command::new(client);
    for r in recipients {
        c.args(["-r", r]);
    }
    ok_stdout(c.arg("-o").arg(&out).arg(&plain).output().unwrap());
    out.display().to_string()
}

fn decrypt(env: &Env, client: &str, file: &str) -> Output {
    env.client(&[client, "-d", "-i", env.stubs_file().to_str().unwrap(), file]).output().unwrap()
}

#[test]
fn setup_writes_one_stub_per_identity_of_either_kind() {
    let env = Env::mixed("pq-setup");
    let pq = env.pq.as_ref().unwrap();
    let written_by_hand = fs::read_to_string(env.stubs_file()).unwrap();
    // A plain identity file, so that setup needs no terminal.
    let plain = env.home.join("plain-identities");
    fs::write(&plain, format!("# classic\n{}\n\n# pq\n{}\n", env.secret_key, pq.secret_key)).unwrap();
    let plain = plain.to_str().unwrap();
    ok_stdout(age_agent(&env, &["setup", "--force", plain]));

    let stubs = fs::read_to_string(env.stubs_file()).unwrap();
    let lines: Vec<_> = stubs.lines().skip(1).collect();
    let recipient = |r: &dyn std::fmt::Display| format!("# recipient: {r}");
    assert_eq!(lines, [&recipient(&env.recipient), &env.stub, &recipient(&pq.recipient), &pq.stub]);
    assert_eq!(lines, written_by_hand.lines().collect::<Vec<_>>());
    let cfg = fs::read_to_string(env.cfg_home.join("age-agent/config.toml")).unwrap();
    for s in [&env.stub, &pq.stub] {
        assert!(cfg.contains(&stub::ref_hex(&stub::decode(s).unwrap())));
    }

    // A bad line fails setup, names the kind, quotes nothing and leaves the stubs alone.
    let bad = env.home.join("bad-identities");
    fs::write(&bad, format!("{}\n{}X\n", env.secret_key, pq.secret_key)).unwrap();
    let out = age_agent(&env, &["setup", "--force", bad.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert!(err.contains("line 2: invalid AGE-SECRET-KEY-PQ-1 identity"), "{err}");
    assert!(!err.contains(&pq.secret_key[..30]) && !err.contains(&env.secret_key), "{err}");
    assert_eq!(fs::read_to_string(env.stubs_file()).unwrap(), stubs);
}

#[test]
fn socket_unwrap_and_status() {
    use age::Recipient;
    let env = Env::mixed("pq-socket");
    let _d = env.spawn_daemon();
    let mut c = env.connect();
    c.unlock(&env.secret(), None, None).unwrap();

    // STA-1: PQ recipients are listed like classic ones.
    let st = c.status().unwrap();
    assert_eq!(st.recipients, [env.recipient.to_string(), env.pq_recipient().to_string()]);
    assert!(st.memory_locked);
    let json: serde_json::Value = serde_json::from_str(&ok_stdout(age_agent(&env, &["status", "--json"]))).unwrap();
    assert_eq!(json["recipients"][1], env.pq_recipient().to_string());

    let key = FileKey::new(Box::new([5; 16]));
    let wire = |r: &dyn Recipient| -> Vec<WireStanza> {
        let to_wire = |s: age_core::format::Stanza| WireStanza { kind: s.tag, args: s.args, body: B64.encode(&s.body) };
        r.wrap_file_key(&key).unwrap().0.into_iter().map(to_wire).collect()
    };
    let (classic, post) = (wire(&env.recipient), wire(env.pq_recipient()));
    let ref_of = |s: &str| vec![stub::ref_hex(&stub::decode(s).unwrap())];
    let (classic_ref, pq_ref) = (ref_of(&env.stub), ref_of(&env.pq.as_ref().unwrap().stub));
    assert_eq!(&c.unwrap(&classic_ref, classic.clone()).unwrap()[..], key.expose_secret());
    assert_eq!(&c.unwrap(&pq_ref, post.clone()).unwrap()[..], key.expose_secret());

    // DEC-2: only the identity the stub names is tried.
    let mut code = |refs: &[String], stanzas| c.unwrap(refs, stanzas).err().and_then(|e| e.code().map(str::to_owned));
    assert_eq!(code(&classic_ref, post.clone()).as_deref(), Some("no_match"));
    assert_eq!(code(&pq_ref, classic).as_deref(), Some("no_match"));
    // DEC-1: unknown types are ignored, malformed known ones reported.
    let mut unknown = post.clone();
    unknown[0].kind = "mlkem9999".into();
    assert_eq!(code(&pq_ref, unknown).as_deref(), Some("no_match"));
    let mut malformed = post;
    malformed[0].args[0].truncate(100);
    assert_eq!(code(&pq_ref, malformed).as_deref(), Some("malformed"));
}

/// Every encrypting client against every decrypting one, for a PQ file, a classic file and a
/// file for two PQ devices; one identity file with both kinds; one prompt per unlock.
#[test]
fn age_and_rage_decrypt_pq_and_classic() {
    if !have("age") || !have("rage") {
        return;
    }
    let env = Env::mixed("pq-clients");
    env.set_prompt_mode("auto");
    let laptop = env.pq_recipient().to_string();
    let phone = age::pq::Identity::generate().to_public().to_string();
    let classic = env.recipient.to_string();
    let mut decryptions = 0;
    for enc in ["age", "rage"] {
        for to in [&[laptop.as_str()][..], &[&classic], &[&phone, &laptop], &[&laptop, &phone]] {
            let f = encrypt_with(&env, enc, to, "hello pq");
            for dec in ["age", "rage"] {
                assert_eq!(ok_stdout(decrypt(&env, dec, &f)), "hello pq", "{enc} -> {dec}");
                decryptions += 1;
                assert_eq!(env.prompts(), 1, "only the first decryption may prompt");
            }
        }
        // Not for us: a clean failure and no prompt.
        let f = encrypt_with(&env, enc, &[&phone], "not for us");
        assert!(!decrypt(&env, "age", &f).status.success());
        assert!(!decrypt(&env, "rage", &f).status.success());
    }
    assert_eq!((decryptions, env.prompts()), (16, 1));

    // Locked, with the user dismissing the prompt: nothing decrypts until the next unlock.
    let f = encrypt_with(&env, "age", &[&laptop], "hello pq");
    assert!(age_agent(&env, &["lock"]).status.success());
    fs::write(&env.pass_file, "wrong").unwrap();
    for client in ["age", "rage"] {
        let out = decrypt(&env, client, &f);
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(env.connect().status().unwrap().locked);
    }
    fs::write(&env.pass_file, PASSPHRASE).unwrap();
    let before = env.prompts();
    for client in ["age", "rage", "age"] {
        assert_eq!(ok_stdout(decrypt(&env, client, &f)), "hello pq");
    }
    assert_eq!(env.prompts(), before + 1);
}

/// A store whose `.age-recipients` holds only PQ keys, written and read by passage itself.
#[test]
fn passage_with_a_pq_only_store() {
    if !have("passage") || !have("age") {
        return;
    }
    let env = Env::mixed("pq-passage");
    env.set_prompt_mode("auto");
    let store = env.home.join(".passage/store");
    fs::create_dir_all(&store).unwrap();
    let phone = age::pq::Identity::generate().to_public();
    fs::write(store.join(".age-recipients"), format!("# laptop\n{}\n# phone\n{phone}\n", env.pq_recipient())).unwrap();
    let passage = |args: &[&str]| {
        let mut c = env.client(&[&["passage"], args].concat());
        c.env("PASSAGE_DIR", &store).env("PASSAGE_IDENTITIES_FILE", env.stubs_file());
        c
    };

    let input = env.root.join("entry");
    fs::write(&input, "s3cret-pw\nuser: me\n").unwrap();
    let insert = passage(&["insert", "-m", "web/shop"]).stdin(fs::File::open(&input).unwrap()).output().unwrap();
    ok_stdout(insert);
    let header = String::from_utf8_lossy(&fs::read(store.join("web/shop.age")).unwrap()).into_owned();
    assert_eq!(header.matches("-> mlkem768x25519 ").count(), 2);
    assert!(!header.contains("-> X25519"));

    assert_eq!(env.prompts(), 0, "encrypting needs no secret");
    for _ in 0..10 {
        assert_eq!(ok_stdout(passage(&["show", "web/shop"]).output().unwrap()), "s3cret-pw\nuser: me\n");
    }
    assert_eq!(env.prompts(), 1);
}
