//! M3 on Windows: the real daemon and plugin over the named pipe, driven by
//! `examples/age_decrypt` (the `age` crate's plugin client, no terminal, like a GUI) with
//! `examples/fake_pinentry`. Each test runs its own agent through `AGE_AGENT_INSTANCE`.
#![cfg(windows)]
#![allow(deprecated)] // classic X25519 recipients must keep working

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use std::{fs, iter, thread};

use age::secrecy::{ExposeSecret, SecretString};
use age::{Encryptor, pq, x25519};
use age_agent::client::Connection;
use age_agent::protocol::WireStanza;
use age_agent::{stub, sys};
use age_core::format::FileKey;
use base64::{Engine, engine::general_purpose::STANDARD as B64};

const PASSPHRASE: &str = "correct horse battery staple";
const AGE_AGENT: &str = env!("CARGO_BIN_EXE_age-agent");

fn bin_dir() -> PathBuf {
    Path::new(AGE_AGENT).parent().unwrap().to_owned()
}

/// `cargo test` builds the examples next to the binaries.
fn example(name: &str) -> PathBuf {
    let p = bin_dir().join("examples").join(format!("{name}.exe"));
    assert!(
        p.exists(),
        "{} missing: run `cargo test` (which builds examples), not `--test windows` alone",
        p.display()
    );
    p
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Env {
    root: PathBuf,
    cfg_home: PathBuf,
    fixtures: PathBuf,
    instance: String,
    pipe: PathBuf,
    recipient: x25519::Recipient,
    /// The identity file holds a classic identity and then this post-quantum one.
    pq: pq::Recipient,
    /// The plaintext of the identity file.
    secrets: String,
}

impl Env {
    fn new(name: &str) -> Env {
        Self::with_config(name, "")
    }

    fn with_config(name: &str, extra: &str) -> Env {
        let root = std::env::temp_dir().join(format!("age-agent-win-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (home, fixtures) = (root.join("home"), root.join("fixtures"));
        let cfg_home = home.join(".config");
        fs::create_dir_all(cfg_home.join("age-agent")).unwrap();
        fs::create_dir_all(&fixtures).unwrap();

        let id = x25519::Identity::generate();
        let recipient = id.to_public();
        let pq_id = pq::Identity::generate();
        let pq = pq_id.to_public();
        let secrets =
            format!("{}\n# post-quantum\n{}\n", id.to_string().expose_secret(), pq_id.to_string().expose_secret());
        let e = Encryptor::with_user_passphrase(SecretString::from(PASSPHRASE.to_owned()));
        let mut buf = Vec::new();
        let mut w = e.wrap_output(&mut buf).unwrap();
        w.write_all(secrets.as_bytes()).unwrap();
        w.finish().unwrap();
        let id_file = home.join("identities");
        fs::write(&id_file, buf).unwrap();

        let pinentry = fixtures.join("pinentry.exe");
        fs::copy(example("fake_pinentry"), &pinentry).unwrap();
        fs::write(fixtures.join("pass.txt"), PASSPHRASE).unwrap();
        fs::write(fixtures.join("delay"), "0").unwrap();

        let (reference, pq_ref) = (stub::reference(&recipient.to_string()), stub::reference(&pq.to_string()));
        fs::write(
            cfg_home.join("age-agent/config.toml"),
            format!(
                "[[identity]]\nfile = '{}'\nrefs = ['{}', '{}']\n[prompt]\nmode = 'pinentry'\npinentry = '{}'\n{extra}",
                id_file.display(),
                stub::ref_hex(&reference),
                stub::ref_hex(&pq_ref),
                pinentry.display()
            ),
        )
        .unwrap();
        fs::write(
            cfg_home.join("age-agent/identities.txt"),
            format!(
                "# recipient: {recipient}\n{}\n# recipient: {pq}\n{}\n",
                stub::encode(&reference),
                stub::encode(&pq_ref)
            ),
        )
        .unwrap();
        let instance = format!("test-{name}-{}", std::process::id());
        let pipe = PathBuf::from(format!(r"\\.\pipe\age-agent-{}-{instance}", sys::current_sid().unwrap()));
        Env { root, cfg_home, fixtures, instance, pipe, recipient, pq, secrets }
    }

    fn command(&self, bin: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut c = Command::new(bin);
        let path = format!("{};{}", bin_dir().display(), std::env::var("PATH").unwrap_or_default());
        c.env("XDG_CONFIG_HOME", &self.cfg_home)
            .env("HOME", self.root.join("home"))
            .env("AGE_AGENT_INSTANCE", &self.instance)
            .env("PATH", path);
        c
    }

    fn spawn_daemon(&self) -> DaemonProc {
        let child = self
            .command(AGE_AGENT)
            .args(["daemon", "--foreground"])
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.root.join("daemon.stderr")).unwrap())
            .spawn()
            .unwrap();
        wait_for("daemon to come up", Duration::from_secs(5), || Connection::connect_to(self.pipe.clone()).is_ok());
        DaemonProc(child)
    }

    fn connect(&self) -> Connection {
        Connection::connect_to(self.pipe.clone()).unwrap()
    }

    fn locked(&self) -> bool {
        self.connect().status().unwrap().locked
    }

    fn encrypted(&self, msg: &str) -> PathBuf {
        let e = Encryptor::with_recipients(iter::once(&self.recipient as &dyn age::Recipient)).unwrap();
        let mut buf = Vec::new();
        let mut w = e.wrap_output(&mut buf).unwrap();
        w.write_all(msg.as_bytes()).unwrap();
        w.finish().unwrap();
        let p = self.root.join(format!("{}.age", msg.len()));
        fs::write(&p, buf).unwrap();
        p
    }

    /// Encrypts to `recipients` with `AGE_AGENT_TEST_CLIENT`, or with the `age` crate.
    fn encrypted_to(&self, name: &str, recipients: &[String], msg: &str) -> PathBuf {
        let p = self.root.join(format!("{name}.age"));
        if let Some(client) = std::env::var_os("AGE_AGENT_TEST_CLIENT") {
            // A file, as many PQ recipients overflow the 32 KiB Windows command line.
            let (list, plain) = (self.root.join("recipients.txt"), self.root.join("plain"));
            fs::write(&list, recipients.join("\n")).unwrap();
            fs::write(&plain, msg).unwrap();
            ok_stdout(self.command(client).arg("-R").arg(list).arg("-o").arg(&p).arg(plain).output().unwrap());
            return p;
        }
        let parsed: Vec<Box<dyn age::Recipient>> = recipients
            .iter()
            .map(|r| match r.parse::<pq::Recipient>() {
                Ok(r) => Box::new(r) as _,
                Err(_) => Box::new(r.parse::<x25519::Recipient>().unwrap()) as _,
            })
            .collect();
        let e = Encryptor::with_recipients(parsed.iter().map(|r| &**r)).unwrap();
        let mut w = e.wrap_output(fs::File::create(&p).unwrap()).unwrap();
        w.write_all(msg.as_bytes()).unwrap();
        w.finish().unwrap();
        p
    }

    /// `AGE_AGENT_TEST_CLIENT=<path to age.exe or rage.exe>` runs every decryption through
    /// that client instead of `examples/age_decrypt`.
    fn decrypt_cmd(&self, file: &Path) -> Command {
        let ids = self.cfg_home.join("age-agent/identities.txt");
        let mut c = match std::env::var_os("AGE_AGENT_TEST_CLIENT") {
            Some(client) => {
                let mut c = self.command(client);
                c.arg("-d").arg("-i").arg(ids).arg(file);
                c
            }
            None => {
                let mut c = self.command(example("age_decrypt"));
                c.arg(ids).arg(file);
                c
            }
        };
        c.stdin(Stdio::null());
        c
    }

    fn decrypt(&self, file: &Path) -> Output {
        self.decrypt_cmd(file).output().unwrap()
    }

    fn prompts(&self) -> usize {
        fs::read_to_string(self.fixtures.join("pinentry.log")).map(|s| s.lines().count()).unwrap_or(0)
    }

    fn unlock(&self) {
        self.connect().unlock(&SecretString::from(PASSPHRASE.to_owned()), None, None).unwrap();
    }

    /// The daemon's hidden notification window, which is titled with the pipe name.
    fn window(&self) -> windows_sys::Win32::Foundation::HWND {
        use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
        let (class, title) = (wide("age-agent-notify"), wide(&self.pipe.display().to_string()));
        let mut hwnd = std::ptr::null_mut();
        wait_for("notification window", Duration::from_secs(5), || {
            // SAFETY: valid NUL-terminated strings.
            hwnd = unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) };
            !hwnd.is_null()
        });
        hwnd
    }

    fn send(&self, msg: u32, wparam: u32) {
        use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW;
        // SAFETY: a live window handle and plain integer arguments.
        unsafe { SendMessageW(self.window(), msg, wparam as usize, 0) };
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Daemons auto-started by the plugin are not our children; stop them here.
        if let Ok(mut c) = Connection::connect_to(self.pipe.clone()) {
            let _ = c.stop();
        }
        if !thread::panicking() {
            thread::sleep(Duration::from_millis(200));
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

/// A daemon we spawned; killed and reaped on drop.
struct DaemonProc(Child);

impl Drop for DaemonProc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(what: &str, within: Duration, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < within, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

fn ok_stdout(out: Output) -> String {
    assert!(out.status.success(), "decrypt failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn exits_within(child: &mut Child, within: Duration) -> Option<std::process::ExitStatus> {
    let t0 = Instant::now();
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return Some(s);
        }
        if t0.elapsed() > within {
            let _ = child.kill();
            return None;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn auto_start_prompt_once_then_lock() {
    let env = Env::new("session");
    let file = env.encrypted("hello windows");
    assert!(Connection::connect_to(env.pipe.clone()).is_err(), "no daemon yet");

    // DMN-1: the plugin starts a detached daemon, then UNL-2 prompts through pinentry.
    assert_eq!(ok_stdout(env.decrypt(&file)), "hello windows");
    assert_eq!(env.prompts(), 1);
    // The daemon outlived the plugin that started it.
    let st = env.connect().status().unwrap();
    assert!(!st.locked);
    assert!(st.memory_locked, "SEC-1: identities should sit in VirtualLock'ed memory");

    for _ in 0..10 {
        assert_eq!(ok_stdout(env.decrypt(&file)), "hello windows");
    }
    assert_eq!(env.prompts(), 1, "an unlocked agent never prompts");

    // LCK-1: after a lock, the next decryption prompts again.
    env.connect().lock().unwrap();
    assert!(env.locked());
    assert_eq!(ok_stdout(env.decrypt(&file)), "hello windows");
    assert_eq!(env.prompts(), 2);
}

#[test]
fn concurrent_decryptions_share_one_prompt() {
    let env = Env::new("concurrent");
    let _d = env.spawn_daemon();
    fs::write(env.fixtures.join("delay"), "2").unwrap();
    let file = env.encrypted("together");
    let children: Vec<_> =
        (0..5).map(|_| env.decrypt_cmd(&file).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()).collect();
    for c in children {
        assert_eq!(ok_stdout(c.wait_with_output().unwrap()), "together");
    }
    assert_eq!(env.prompts(), 1);
}

#[test]
fn lock_cancels_a_pending_prompt() {
    let env = Env::new("cancel");
    let _d = env.spawn_daemon();
    fs::write(env.fixtures.join("delay"), "60").unwrap();
    let file = env.encrypted("never");
    let mut child = env.decrypt_cmd(&file).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for("the prompt", Duration::from_secs(10), || env.prompts() == 1);
    env.connect().lock().unwrap();
    let status = exits_within(&mut child, Duration::from_secs(5)).expect("the pending prompt was not cancelled");
    assert!(!status.success());
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(err.contains("cancelled"), "{err}");
    assert!(env.locked());
}

#[test]
fn session_lock_suspend_and_logoff_messages() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WM_ENDSESSION, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
        WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
    };
    let env = Env::new("autolock");
    let mut d = env.spawn_daemon();
    let within_a_second = |what| wait_for(what, Duration::from_secs(1), || env.locked());

    env.unlock();
    env.send(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
    env.send(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC);
    assert!(!env.locked(), "harmless notifications must not lock");
    env.send(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    within_a_second("lock on session lock");

    env.unlock();
    env.send(WM_POWERBROADCAST, PBT_APMSUSPEND);
    within_a_second("lock on suspend");

    // LCK-4: log-off wipes and exits.
    env.unlock();
    env.send(WM_ENDSESSION, 1);
    assert!(exits_within(&mut d.0, Duration::from_secs(2)).is_some(), "daemon did not exit on WM_ENDSESSION");
}

#[test]
fn config_flags_turn_triggers_off() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK,
    };
    let env = Env::with_config("flags", "[agent]\nlock_on_screen_lock = false\nlock_on_suspend = false\n");
    let _d = env.spawn_daemon();
    env.unlock();
    env.send(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    env.send(WM_POWERBROADCAST, PBT_APMSUSPEND);
    thread::sleep(Duration::from_millis(300));
    assert!(!env.locked());
}

/// LCK-3: a daemon started with an invalid config would never watch for locks, even once the
/// config is fixed. It refuses to start, clients say why, and after the fix auto-lock works.
#[test]
fn an_invalid_config_never_leaves_a_daemon_without_auto_lock() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK};
    let env = Env::new("badcfg");
    let file = env.encrypted("fixed");
    let config = env.cfg_home.join("age-agent/config.toml");
    let good = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{good}\n[agent\n")).unwrap();

    let refused = |mut c: Command, how: &str| {
        let mut child = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let status = exits_within(&mut child, Duration::from_secs(10)).unwrap_or_else(|| panic!("{how} did not exit"));
        let mut err = String::new();
        child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert!(!status.success() && err.contains("config.toml: TOML parse error"), "{how}: {err}");
        assert!(Connection::connect_to(env.pipe.clone()).is_err(), "{how} left a daemon");
    };
    for args in [&["daemon", "--foreground"][..], &["daemon"], &["unlock"]] {
        let mut c = env.command(AGE_AGENT);
        c.args(args);
        refused(c, &args.join(" "));
    }
    refused(env.decrypt_cmd(&file), "a decryption");
    assert_eq!(env.prompts(), 0);

    fs::write(&config, good).unwrap();
    assert_eq!(ok_stdout(env.decrypt(&file)), "fixed");
    assert!(!env.locked());
    env.send(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    wait_for("lock on session lock", Duration::from_secs(1), || env.locked());
}

#[test]
fn second_daemon_refuses_to_start_and_stop_exits() {
    let env = Env::new("dmn2");
    let mut d = env.spawn_daemon();
    let out = env.command(AGE_AGENT).args(["daemon", "--foreground"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"), "{out:?}");

    env.connect().stop().unwrap();
    assert!(exits_within(&mut d.0, Duration::from_secs(2)).is_some(), "daemon did not exit on stop");
    let status = env.command(AGE_AGENT).args(["status"]).output().unwrap();
    assert_eq!(status.status.code(), Some(2), "STA-1: no daemon");
}

/// SEC-5: a pipe created before the daemon is never joined, and a client talking to it
/// gives up instead of hanging.
#[test]
fn squatted_pipe_is_detected() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};
    let env = Env::new("squat");
    let name = wide(&env.pipe.display().to_string());
    // SAFETY: valid name; default security; closed below.
    let squatter = unsafe {
        CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 4, 4096, 4096, 0, std::ptr::null())
    };
    assert_ne!(squatter, INVALID_HANDLE_VALUE);

    let mut d = env.command(AGE_AGENT).args(["daemon", "--foreground"]).stderr(Stdio::piped()).spawn().unwrap();
    let status = exits_within(&mut d, Duration::from_secs(15)).expect("daemon should refuse the squatted name");
    assert!(!status.success());

    let t0 = Instant::now();
    assert!(Connection::connect_to(env.pipe.clone()).is_err(), "a squatter that never answers is not a daemon");
    assert!(t0.elapsed() < Duration::from_secs(10));
    // SAFETY: our own handle, closed once.
    unsafe { CloseHandle(squatter) };
}

#[test]
fn hostile_protocol_input_is_rejected_and_daemon_survives() {
    let env = Env::new("hostile");
    let _d = env.spawn_daemon();
    let exchange = |payload: &[u8]| -> String {
        let mut s = sys::connect(&env.pipe).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(payload).unwrap();
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).is_err() {
            return String::new(); // the daemon hung up, which is fine
        }
        let mut buf = vec![0; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    };
    let frame = |json: &str| [&(json.len() as u32).to_be_bytes()[..], json.as_bytes()].concat();
    assert_eq!(exchange(&(u32::MAX).to_be_bytes()), "");
    assert!(exchange(&frame("{\"type\":\"status\"}")).contains("expected hello first"));
    assert!(exchange(&frame("not json")).contains("bad_request"));
    assert!(exchange(&frame("{\"type\":\"export\"}")).contains("bad_request"));
    assert!(env.connect().status().unwrap().locked, "daemon still serves");
}

/// `SeDebugPrivilege` opens any process whatever its DACL says. Administrators are out of scope,
/// but PowerShell enables it for its children, as on the CI runners. Does nothing without it.
fn drop_debug_privilege() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut debug = LUID_AND_ATTRIBUTES::default(); // no attributes: disabled
    let mut token = std::ptr::null_mut();
    // SAFETY: a constant name, valid out-pointers, and a token handle that we own once opened.
    unsafe {
        assert_ne!(LookupPrivilegeValueW(std::ptr::null(), SE_DEBUG_NAME, &mut debug.Luid), 0);
        assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token), 0);
        let token = OwnedHandle::from_raw_handle(token);
        let new = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [debug] };
        let ok = AdjustTokenPrivileges(token.as_raw_handle(), 0, &new, 0, std::ptr::null_mut(), std::ptr::null_mut());
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }
}

/// SEC-2: same-user processes may query and terminate the daemon, not read its memory.
#[test]
fn daemon_memory_is_not_readable_by_same_user_processes() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ, PROCESS_VM_WRITE,
    };
    drop_debug_privilege();
    let env = Env::new("dacl");
    let d = env.spawn_daemon();
    env.unlock();
    for (access, allowed) in [
        (PROCESS_VM_READ, false),
        (PROCESS_VM_WRITE, false),
        (PROCESS_QUERY_LIMITED_INFORMATION, true),
        (PROCESS_TERMINATE, true),
    ] {
        // SAFETY: OpenProcess has no memory preconditions; the handle is closed below.
        let h = unsafe { OpenProcess(access, 0, d.0.id()) };
        assert_eq!(!h.is_null(), allowed, "access {access:#x}");
        if !h.is_null() {
            unsafe { CloseHandle(h) };
        }
    }
}

/// UNL-5 plumbing: `age-agent native-pinentry` speaks Assuan (GETPIN is not sent here: it
/// would open the credential dialog).
#[test]
fn native_pinentry_speaks_assuan() {
    let mut p =
        Command::new(AGE_AGENT).arg("native-pinentry").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = p.stdin.take().unwrap();
    let mut out = BufReader::new(p.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert!(line.starts_with("OK"), "{line}");
    for cmd in ["SETTITLE age-agent", "SETDESC Unlock%0Aage-agent", "BYE"] {
        writeln!(stdin, "{cmd}").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert!(line.starts_with("OK"), "{cmd}: {line}");
    }
    assert!(p.wait().unwrap().success());
}

/// Post-quantum and classic files through one agent and one prompt, up to a header that takes
/// most of a 64 KiB message on the pipe (SEC-6).
#[test]
fn pq_and_classic_files_share_one_prompt() {
    let env = Env::new("pq-files");
    let (laptop, classic) = (env.pq.to_string(), env.recipient.to_string());
    let phone = pq::Identity::generate().to_public().to_string();
    let mut many = vec![phone.clone(); 35];
    many.push(laptop.clone());
    for (name, to) in [
        ("pq", vec![laptop.clone()]),
        ("classic", vec![classic]),
        ("phone-first", vec![phone.clone(), laptop.clone()]),
        ("laptop-first", vec![laptop.clone(), phone.clone()]),
        ("many", many),
    ] {
        let file = env.encrypted_to(name, &to, "hello pq");
        let header = String::from_utf8_lossy(&fs::read(&file).unwrap()).into_owned();
        let expected = if name == "classic" { 0 } else { to.len() };
        assert_eq!(header.matches("-> mlkem768x25519 ").count(), expected, "{name}");
        assert_eq!(ok_stdout(env.decrypt(&file)), "hello pq", "{name}");
        assert_eq!(env.prompts(), 1, "{name}: only the first decryption may prompt");
    }
    assert!(env.connect().status().unwrap().memory_locked);

    let out = env.decrypt(&env.encrypted_to("not-for-us", &[phone], "secret"));
    assert!(!out.status.success() && out.stdout.is_empty());

    // LCK-1: a lock wipes the post-quantum identity too.
    env.connect().lock().unwrap();
    let file = env.encrypted_to("after-lock", &[laptop], "hello again");
    fs::write(env.fixtures.join("pass.txt"), "wrong").unwrap();
    assert!(!env.decrypt(&file).status.success());
    assert!(env.locked());
    fs::write(env.fixtures.join("pass.txt"), PASSPHRASE).unwrap();
    assert_eq!(ok_stdout(env.decrypt(&file)), "hello again");
}

/// STA-1, DEC-1 and DEC-2 for post-quantum identities over the pipe.
#[test]
fn pq_status_and_unwrap_over_the_pipe() {
    use age::Recipient;
    let env = Env::new("pq-pipe");
    let _d = env.spawn_daemon();
    env.unlock();
    let mut c = env.connect();
    assert_eq!(c.status().unwrap().recipients, [env.recipient.to_string(), env.pq.to_string()]);

    let key = FileKey::new(Box::new([5; 16]));
    let wire = |r: &dyn Recipient| -> Vec<WireStanza> {
        let to_wire = |s: age_core::format::Stanza| WireStanza { kind: s.tag, args: s.args, body: B64.encode(&s.body) };
        r.wrap_file_key(&key).unwrap().0.into_iter().map(to_wire).collect()
    };
    let refs = |r: String| vec![stub::ref_hex(&stub::reference(&r))];
    let (classic_ref, pq_ref) = (refs(env.recipient.to_string()), refs(env.pq.to_string()));
    let post = wire(&env.pq);
    assert_eq!(&c.unwrap(&pq_ref, post.clone()).unwrap()[..], key.expose_secret());
    let mut code = |refs: &[String], stanzas| c.unwrap(refs, stanzas).err().and_then(|e| e.code().map(str::to_owned));
    assert_eq!(code(&classic_ref, post.clone()).as_deref(), Some("no_match"));
    let mut malformed = post;
    malformed[0].args[0].truncate(100);
    assert_eq!(code(&pq_ref, malformed).as_deref(), Some("malformed"));
}

/// `setup` parses post-quantum keys on the main thread, whose stack is only 1 MiB here.
#[test]
fn setup_writes_a_stub_per_identity_of_either_kind() {
    let env = Env::new("pq-setup");
    let stubs_file = env.cfg_home.join("age-agent/identities.txt");
    let by_hand = fs::read_to_string(&stubs_file).unwrap();
    // A plain identity file, so that setup needs no terminal; CRLF, as Windows editors save it.
    let plain = env.root.join("home").join("plain-identities");
    fs::write(&plain, env.secrets.replace('\n', "\r\n")).unwrap();
    ok_stdout(env.command(AGE_AGENT).args(["setup", "--force"]).arg(&plain).stdin(Stdio::null()).output().unwrap());
    let stubs = fs::read_to_string(&stubs_file).unwrap();
    assert_eq!(stubs.lines().skip(1).collect::<Vec<_>>(), by_hand.lines().collect::<Vec<_>>());

    // The config and stubs `setup` wrote serve a post-quantum file.
    let file = env.encrypted_to("after-setup", &[env.pq.to_string()], "set up");
    assert_eq!(ok_stdout(env.decrypt(&file)), "set up");
}

/// SET-2 over the pipe: `setup` locks an unlocked agent so that it loads new identities, and
/// leaves an absent or locked one alone. An identity the config gained any other way is `stale`.
#[test]
fn identities_added_while_unlocked() {
    const LOCKED_LINE: &str = "locked the running agent";
    let env = Env::new("stale");
    let plain = env.root.join("home").join("plain-identities");
    let setup = |instance: &str, text: &str| {
        fs::write(&plain, text).unwrap();
        let mut c = env.command(AGE_AGENT);
        c.args(["setup", "--force"]).arg(&plain).env("AGE_AGENT_INSTANCE", instance).stdin(Stdio::null());
        let out = c.output().unwrap();
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        ok_stdout(out).contains(LOCKED_LINE)
    };
    let new_key = |text: &str| {
        let id = pq::Identity::generate();
        (id.to_public().to_string(), format!("{text}{}\n", id.to_string().expose_secret()))
    };

    assert!(!setup(&env.instance, &env.secrets), "no daemon to lock");
    assert!(Connection::connect_to(env.pipe.clone()).is_err(), "setup must not start a daemon");
    let _d = env.spawn_daemon();
    assert!(!setup(&env.instance, &env.secrets), "already locked");

    env.unlock();
    let (first, text) = new_key(&env.secrets);
    assert!(setup(&env.instance, &text));
    assert!(env.locked());
    env.unlock();
    let file = env.encrypted_to("first", &[first], "first");
    assert_eq!(ok_stdout(env.decrypt(&file)), "first");

    // Under another instance name, setup updates the config without reaching our daemon.
    let (second, text) = new_key(&text);
    assert!(!setup(&format!("{}-other", env.instance), &text));
    let file = env.encrypted_to("second", &[second], "second");
    let out = env.decrypt(&file);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !out.status.success() && err.contains("unlocked before this identity was added; run `age-agent lock`"),
        "{err}"
    );
    assert_eq!(env.prompts(), 0);
    // The advice in the message works: one prompt, then the new identity is there.
    assert!(env.command(AGE_AGENT).arg("lock").status().unwrap().success());
    assert_eq!(ok_stdout(env.decrypt(&file)), "second");
    assert_eq!(env.prompts(), 1);
}

fn config_file(env: &Env) -> PathBuf {
    env.cfg_home.join("age-agent/config.toml")
}

fn stubs_file(env: &Env) -> PathBuf {
    env.cfg_home.join("age-agent/identities.txt")
}

fn setup(env: &Env, file: &Path) -> Output {
    env.command(AGE_AGENT).args(["setup", "--force"]).arg(file).stdin(Stdio::null()).output().unwrap()
}

/// An identity file that needs no terminal.
fn plain_identities(env: &Env) -> PathBuf {
    let p = env.root.join("plain-identities");
    fs::write(&p, &env.secrets).unwrap();
    p
}

fn outputs(env: &Env) -> (Vec<u8>, Vec<u8>) {
    (fs::read(stubs_file(env)).unwrap(), fs::read(config_file(env)).unwrap())
}

fn no_leftovers(env: &Env) {
    let names: Vec<_> = fs::read_dir(env.cfg_home.join("age-agent")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

/// False where the account may not create symlinks (no administrator rights or Developer Mode).
fn symlink(original: &Path, link: &Path) -> bool {
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    match std::os::windows::fs::symlink_file(original, link) {
        Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            eprintln!("skipping the symlink checks: {e}");
            false
        }
        r => {
            r.unwrap();
            true
        }
    }
}

/// SET-2: `setup` never modifies an identity file, whichever way an output leads to it.
#[test]
fn a_setup_output_that_is_an_input_is_refused() {
    let env = Env::new("setup-collide");
    let (id, stubs, config) = (plain_identities(&env), stubs_file(&env), config_file(&env));
    let config_before = fs::read(&config).unwrap();
    let refused = |input: &Path, how: &str| {
        let out = setup(&env, input);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains("is the same file as"), "{how}: {err}");
        assert_eq!(fs::read_to_string(&id).unwrap(), env.secrets, "{how}");
        no_leftovers(&env);
    };

    fs::remove_file(&stubs).unwrap();
    fs::hard_link(&id, &stubs).unwrap();
    refused(&id, "hard link");
    refused(&stubs, "identical path");
    refused(&stubs.with_file_name("IDENTITIES.TXT"), "the same path in another case");
    fs::remove_file(&stubs).unwrap();
    if symlink(&id, &stubs) {
        refused(&id, "stub path is a symlink to the input");
        refused(&stubs, "the input is that symlink");
        fs::remove_file(&stubs).unwrap();
    }
    assert_eq!(fs::read(&config).unwrap(), config_before);

    fs::write(&stubs, "# no stubs yet\n").unwrap();
    fs::remove_file(&config).unwrap();
    fs::hard_link(&id, &config).unwrap();
    refused(&id, "config path is a hard link to the input");
}

/// The stub path may hold the only copy of an identity that is not among the inputs.
#[test]
fn setup_keeps_identities_found_at_the_stub_path() {
    let env = Env::new("setup-secrets");
    let input = plain_identities(&env);
    let config_before = fs::read(config_file(&env)).unwrap();
    let encrypted = fs::read(env.root.join("home/identities")).unwrap();
    let plain = format!("# k\r\n{}", env.secrets.replace('\n', "\r\n")).into_bytes();
    for (what, content) in [("encrypted", encrypted), ("plain", plain)] {
        fs::write(stubs_file(&env), &content).unwrap();
        let out = setup(&env, &input);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains("holds identities, not stubs"), "{what}: {err}");
        assert!(!err.contains("AGE-SECRET-KEY-"), "{what}");
        assert_eq!(outputs(&env), (content, config_before.clone()), "{what}");
    }
}

/// Outputs are new files moved into place; a symlinked output (dotfiles) stays a symlink.
#[test]
fn setup_replaces_its_outputs_instead_of_writing_into_them() {
    let env = Env::new("setup-replace");
    let input = plain_identities(&env);
    let before = outputs(&env);
    let old = [stubs_file(&env), config_file(&env)].map(|out| {
        let kept = env.root.join(out.file_name().unwrap());
        fs::hard_link(&out, &kept).unwrap();
        kept
    });
    ok_stdout(setup(&env, &input));
    assert_eq!((fs::read(&old[0]).unwrap(), fs::read(&old[1]).unwrap()), before, "written in place");
    let after = outputs(&env);
    assert!(after.0 != before.0 && after.1 != before.1, "nothing was replaced");
    no_leftovers(&env);

    // `old` now plays the dotfiles directory.
    for (out, real) in [stubs_file(&env), config_file(&env)].iter().zip(&old) {
        fs::remove_file(out).unwrap();
        if !symlink(real, out) {
            return;
        }
    }
    ok_stdout(setup(&env, &input));
    for (out, real) in [stubs_file(&env), config_file(&env)].iter().zip(&old) {
        assert_eq!(&fs::read_link(out).unwrap(), real);
    }
    assert_eq!(fs::read(&old[0]).unwrap(), after.0);
    assert_eq!(fs::read(&old[1]).unwrap(), after.1);
    no_leftovers(&env);

    fs::remove_file(&old[0]).unwrap();
    let out = setup(&env, &input);
    assert!(!out.status.success(), "a dangling symlink has no file to replace");
    assert_eq!(fs::read(&old[1]).unwrap(), after.1, "a failed setup changes nothing");
}

/// UNL-1: one passphrase opens every configured file, so `setup` accepts no other set.
#[test]
fn setup_requires_one_passphrase_for_all_encrypted_files() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000; // a console of its own, never shown

    let env = Env::new("setup-passphrases");
    let new_file = |name: &str, passphrase: &str| {
        let e = Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
        let p = env.root.join(name);
        let mut w = e.wrap_output(fs::File::create(&p).unwrap()).unwrap();
        w.write_all(pq::Identity::generate().to_string().expose_secret().as_bytes()).unwrap();
        w.finish().unwrap();
        p
    };
    let first = env.root.join("home/identities");
    let same = new_file("same", PASSPHRASE);
    let other = new_file("other", "another passphrase");
    let plain = env.root.join("plain-identities");
    fs::write(&plain, pq::Identity::generate().to_string().expose_secret()).unwrap();
    // The surplus lines make a `setup` that asks too often fail, where it would wait forever.
    let typing = |lines: &[&str], files: [&Path; 3]| {
        let lines = [lines, &["surplus"; 9]].concat().join("\n");
        let mut c = env.command(example("type_on_console"));
        c.arg(lines).args([AGE_AGENT, "setup", "--force"]).args(files).creation_flags(CREATE_NO_WINDOW);
        let out = c.stdin(Stdio::null()).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };

    let before = outputs(&env);
    let (ok, err) = typing(&[PASSPHRASE, "another passphrase"], [&first, &plain, &other]);
    assert!(!ok && err.contains("other has a different passphrase"), "{err}");
    assert_eq!(outputs(&env), before);
    no_leftovers(&env);

    // A typo on the first file is still forgiven, then nothing else is asked.
    let (ok, err) = typing(&["typo", PASSPHRASE], [&plain, &first, &same]);
    assert!(ok, "{err}");
    let _d = env.spawn_daemon();
    env.unlock();
    assert_eq!(env.connect().status().unwrap().recipients.len(), 4);
}

/// SEC-6: a session that does not fit in a `status` reply is refused up front, by `setup` and,
/// for a file that grew since, by `unlock`. Just below the limit, everything works.
#[test]
fn setup_refuses_more_identities_than_status_can_report() {
    let env = Env::new("setup-many");
    let file = env.root.join("plain-identities");
    let ids: Vec<_> = (0..34).map(|_| pq::Identity::generate().to_string().expose_secret().to_owned()).collect();
    fs::write(&file, ids.join("\n")).unwrap();
    let before = outputs(&env);
    let out = setup(&env, &file);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success() && err.contains("too many identities (34)"), "{err}");
    assert_eq!(outputs(&env), before);
    no_leftovers(&env);

    fs::write(&file, ids[..33].join("\n")).unwrap();
    ok_stdout(setup(&env, &file));
    let _d = env.spawn_daemon();
    env.unlock();
    let mut c = env.connect();
    let st = c.status().unwrap();
    assert_eq!((st.locked, st.recipients.len()), (false, 33));

    c.lock().unwrap();
    fs::write(&file, ids.join("\n")).unwrap();
    let err = c.unlock(&SecretString::from(PASSPHRASE.to_owned()), None, None).unwrap_err().to_string();
    assert!(err.contains("too many identities (34)"), "{err}");
    assert!(env.locked());
}
