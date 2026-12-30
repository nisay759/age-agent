//! What `setup` writes, and above all what it must never write to (SET-2).
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use common::*;

fn setup(env: &Env, file: &Path) -> Output {
    env.command(AGE_AGENT).args(["setup", "--force"]).arg(file).stdin(Stdio::null()).output().unwrap()
}

fn config_file(env: &Env) -> PathBuf {
    env.cfg_home.join("age-agent/config.toml")
}

/// Bytes, permissions and inode of a file.
fn snapshot(p: &Path) -> (Vec<u8>, u32, u64) {
    let m = fs::metadata(p).unwrap();
    (fs::read(p).unwrap(), m.permissions().mode(), m.ino())
}

fn no_leftovers(env: &Env) {
    let names: Vec<_> = fs::read_dir(env.cfg_home.join("age-agent")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn an_output_that_is_an_input_is_refused() {
    let env = Env::new("setup-collide");
    let (id, stubs, config) = (env.home.join("identities"), env.stubs_file(), config_file(&env));
    fs::set_permissions(&id, fs::Permissions::from_mode(0o600)).unwrap();
    let (id_before, config_before) = (snapshot(&id), snapshot(&config));
    let refused = |input: &Path, how: &str| {
        let out = setup(&env, input);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains("is the same file as"), "{how}: {err}");
        assert_eq!(snapshot(&id), id_before, "{how}");
        assert_eq!(snapshot(&config), config_before, "{how}");
        no_leftovers(&env);
    };

    fs::remove_file(&stubs).unwrap();
    symlink(&id, &stubs).unwrap();
    refused(&id, "stub path is a symlink to the input");
    refused(&stubs, "the input is that symlink");

    fs::remove_file(&stubs).unwrap();
    fs::hard_link(&id, &stubs).unwrap();
    refused(&id, "hard link");
    refused(&stubs, "identical path");
}

/// The stub path may hold the only copy of an identity that is not among the inputs.
#[test]
fn identities_at_the_stub_path_are_not_overwritten() {
    let env = Env::new("setup-secrets");
    let input = env.root.join("plain");
    fs::write(&input, format!("{}\n", env.secret_key)).unwrap();
    let encrypted = fs::read(env.home.join("identities")).unwrap();
    for (what, content) in [("encrypted", encrypted), ("plain", format!("# k\n{}\n", env.secret_key).into_bytes())] {
        fs::write(env.stubs_file(), &content).unwrap();
        let out = setup(&env, &input);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains("holds identities, not stubs"), "{what}: {err}");
        assert!(!err.contains(&env.secret_key));
        assert_eq!(fs::read(env.stubs_file()).unwrap(), content, "{what}");
    }
}

/// Outputs are new files moved into place; a symlinked output (dotfiles) stays a symlink.
#[test]
fn outputs_are_replaced_through_symlinks() {
    let env = Env::new("setup-symlink");
    let input = env.root.join("plain");
    fs::write(&input, format!("{}\n", env.secret_key)).unwrap();
    let dotfiles = env.home.join("dotfiles");
    fs::create_dir(&dotfiles).unwrap();
    let mut links = vec![];
    for out in [env.stubs_file(), config_file(&env)] {
        let real = dotfiles.join(out.file_name().unwrap());
        fs::rename(&out, &real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, &out).unwrap();
        links.push((out, real));
    }
    let old_inode = fs::metadata(&links[0].1).unwrap().ino();
    ok_stdout(setup(&env, &input));
    for (out, real) in &links {
        assert_eq!(&fs::read_link(out).unwrap(), real);
    }
    assert!(fs::read_to_string(&links[0].1).unwrap().contains(&env.stub));
    assert!(fs::read_to_string(&links[1].1).unwrap().contains(input.to_str().unwrap()));
    assert_ne!(fs::metadata(&links[0].1).unwrap().ino(), old_inode, "written in place");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&links[0].1), mode(&links[1].1)), (0o644, 0o600));
    no_leftovers(&env);
    assert_eq!(fs::read_dir(&dotfiles).unwrap().count(), 2);

    fs::remove_file(&links[0].1).unwrap();
    let config = fs::read(&links[1].1).unwrap();
    let out = setup(&env, &input);
    assert!(!out.status.success(), "a dangling symlink has no file to replace");
    assert_eq!(fs::read(&links[1].1).unwrap(), config, "a failed setup changes nothing");
}

/// UNL-1: one passphrase opens every configured file, so `setup` accepts no other set.
#[test]
fn encrypted_files_must_share_a_passphrase() {
    if !have("python3") {
        return;
    }
    let env = Env::new("setup-passphrases");
    let new_file = |name: &str, passphrase: Option<&str>| {
        let secret = age::pq::Identity::generate().to_string();
        let text = age::secrecy::ExposeSecret::expose_secret(&secret).to_owned() + "\n";
        let p = env.home.join(name);
        match passphrase {
            Some(pass) => write_encrypted(&p, &text, pass),
            None => fs::write(&p, text).unwrap(),
        }
        p.display().to_string()
    };
    let first = env.home.join("identities").display().to_string();
    let same = new_file("same", Some(PASSPHRASE));
    let other = new_file("other", Some("another passphrase"));
    let plain = new_file("plain", None);
    let before = (snapshot(&env.stubs_file()), snapshot(&config_file(&env)));

    let out = typing(&env, &[PASSPHRASE, "another passphrase"], &["setup", "--force", &first, &plain, &other]);
    let shown = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(!out.status.success() && shown.contains("other has a different passphrase"), "{shown}");
    assert_eq!((snapshot(&env.stubs_file()), snapshot(&config_file(&env))), before);

    // A typo on the first file is still forgiven, then nothing else is asked.
    let out = typing(&env, &["typo", PASSPHRASE], &["setup", "--force", &plain, &first, &same]);
    let shown = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{shown}");
    assert_eq!(shown.matches("Passphrase: ").count(), 2, "{shown}");
    on_a_terminal(&env, &["unlock"]);
    assert_eq!(env.connect().status().unwrap().recipients.len(), 3);
}

/// SEC-6: a session that does not fit in a `status` reply is refused up front, by `setup` and,
/// for a file that grew since, by `unlock`. Just below the limit, everything works.
#[test]
fn too_many_identities_are_refused_not_hidden() {
    let env = Env::new("setup-many");
    let file = env.root.join("plain");
    let write = |ids: &[age::pq::Identity]| {
        let lines: Vec<_> =
            ids.iter().map(|i| age::secrecy::ExposeSecret::expose_secret(&i.to_string()).to_owned()).collect();
        fs::write(&file, lines.join("\n")).unwrap();
    };
    let ids: Vec<_> = (0..34).map(|_| age::pq::Identity::generate()).collect();
    write(&ids);
    let before = (snapshot(&env.stubs_file()), snapshot(&config_file(&env)));
    let out = setup(&env, &file);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success() && err.contains("too many identities (34)"), "{err}");
    assert_eq!((snapshot(&env.stubs_file()), snapshot(&config_file(&env))), before);

    write(&ids[..33]);
    ok_stdout(setup(&env, &file));
    let _d = env.spawn_daemon();
    let mut c = env.connect();
    c.unlock(&env.secret(), None, None).unwrap();
    let st = c.status().unwrap();
    assert_eq!((st.locked, st.recipients.len()), (false, 33));

    c.lock().unwrap();
    write(&ids);
    let err = c.unlock(&env.secret(), None, None).unwrap_err().to_string();
    assert!(err.contains("too many identities (34)"), "{err}");
    assert!(c.status().unwrap().locked);
}
