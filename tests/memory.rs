//! SEC-1 regression: after an unlock the only copy of a private key in this process's
//! writable memory is the one inside the locked identity vector, and after a lock there is
//! none, for both key types. An unwrap must leave no copy behind either. Runs the daemon's exact
//! loading path on a worker thread (like a connection thread) and scans every private writable
//! mapping, through `/proc/self/mem` on Linux and `VirtualQuery` on Windows.
#![cfg(any(target_os = "linux", windows))]

use std::fs;
use std::io::Write;
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use age::Recipient;
use age::secrecy::{ExposeSecret, SecretString};
use age_agent::config::{Config, IdentityEntry};
use age_agent::daemon::{Daemon, Session};
use age_agent::protocol::{Request, Response, WireStanza};
use age_agent::{identities, stub};
use age_core::format::FileKey;
use base64::{Engine, engine::general_purpose::STANDARD as B64};

/// A fixed test identity. Both forms are constants in read-only memory, so this harness
/// itself never leaves a copy of the needle in writable memory.
const RAW_KEY: [u8; 32] = [
    0x50, 0x79, 0xa8, 0xc7, 0xb1, 0xd9, 0x7f, 0x8b, 0xf6, 0xf9, 0x44, 0xd4, 0x5d, 0xf6, 0x0f, 0xeb, 0x12, 0x65, 0xfa,
    0xb8, 0x73, 0xf2, 0xa0, 0x58, 0x20, 0x0b, 0x32, 0xf2, 0x78, 0x20, 0xc0, 0x7c,
];
const SECRET_LINE: &str = "AGE-SECRET-KEY-12PU633A3M9LCHAHEGN29MAS0AVFXT74CW0E2QKPQPVE0Y7PQCP7QT65ZWP";

/// The same for a post-quantum identity, whose private key is a 32-byte seed. `PQ_MLKEM_D` and
/// `PQ_X25519` are bytes 0..32 and 64..96 of SHAKE256(seed): the ML-KEM and X25519 private
/// keys it expands to while parsing and unwrapping. Either is as sensitive as its half of the
/// seed, and neither is ever stored.
const PQ_SEED: [u8; 32] = [
    0x5d, 0x87, 0xf3, 0x07, 0xca, 0x85, 0x79, 0x5b, 0xea, 0x11, 0x0c, 0x4e, 0xd6, 0xb1, 0x22, 0xb5, 0x67, 0x64, 0xe3,
    0x25, 0xea, 0xe6, 0xa7, 0xf9, 0xae, 0x2d, 0xd3, 0x46, 0x34, 0x4f, 0xde, 0x08,
];
const PQ_MLKEM_D: [u8; 32] = [
    0x4c, 0x1e, 0xfd, 0x8b, 0x45, 0xfa, 0xb2, 0x2f, 0x7a, 0x41, 0x24, 0xa3, 0x6c, 0xd7, 0x7e, 0x85, 0x04, 0x3f, 0xa3,
    0xb7, 0x3a, 0x0d, 0xc1, 0x05, 0xc9, 0x73, 0xf9, 0xa0, 0xb6, 0x66, 0x65, 0x5b,
];
const PQ_X25519: [u8; 32] = [
    0xd5, 0xeb, 0xb3, 0x0c, 0x2c, 0x20, 0x5b, 0x80, 0x6d, 0xc9, 0x73, 0xfa, 0x6d, 0xfd, 0x08, 0xfa, 0xcc, 0x08, 0xbf,
    0x97, 0x54, 0x9f, 0xcb, 0xf8, 0x96, 0xb4, 0xc1, 0x2d, 0x3f, 0x6b, 0xa8, 0xc4,
];
/// The first 16 coefficients of ML-KEM's secret vector ŝ for that key (FIPS 203, computed
/// independently), as the little-endian `u16`s the `ml-kem` crate holds on the heap.
const PQ_MLKEM_S: [u8; 32] = [
    0xd7, 0x0a, 0xea, 0x0a, 0xba, 0x0b, 0x7e, 0x04, 0x0b, 0x0c, 0x24, 0x05, 0xea, 0x04, 0xdd, 0x0c, 0x02, 0x08, 0xce,
    0x03, 0x5e, 0x08, 0xeb, 0x06, 0x0f, 0x00, 0x5d, 0x06, 0xc5, 0x09, 0xb7, 0x00,
];
const PQ_SECRET_LINE: &str = "AGE-SECRET-KEY-PQ-1TKRLXP72S4U4H6S3P38DDVFZK4NKFCE9ATN207DW9HF5VDZ0MCYQJ2NAC6";
const PASSPHRASE: &str = "memory-test-passphrase-3f9c";

const CHUNK: usize = 1 << 20;

/// This process's own memory, as the OS reports it.
#[cfg(target_os = "linux")]
struct Memory(fs::File);

#[cfg(target_os = "linux")]
impl Memory {
    fn open() -> Self {
        Self(fs::File::open("/proc/self/mem").unwrap())
    }

    /// Private writable mappings, without the main thread's stack.
    fn regions(&self) -> Vec<(usize, usize)> {
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let region = |line: &str| {
            let mut it = line.split_whitespace();
            let (range, perms) = (it.next().unwrap(), it.next().unwrap());
            let name = it.nth(3).unwrap_or("");
            if !perms.starts_with("rw") || perms.ends_with('s') || name == "[stack]" || name.starts_with("[v") {
                return None;
            }
            let (a, b) = range.split_once('-').unwrap();
            Some((usize::from_str_radix(a, 16).unwrap(), usize::from_str_radix(b, 16).unwrap()))
        };
        maps.lines().filter_map(region).collect()
    }

    fn read(&mut self, pos: usize, buf: &mut [u8]) -> bool {
        use std::io::{Read, Seek, SeekFrom};
        self.0.seek(SeekFrom::Start(pos as u64)).is_ok() && self.0.read_exact(buf).is_ok()
    }
}

#[cfg(windows)]
struct Memory;

#[cfg(windows)]
impl Memory {
    fn open() -> Self {
        Self
    }

    /// Committed, writable, unshared regions: heaps, every thread's stack and writable image
    /// sections. Guard pages cannot be read and hold nothing yet.
    fn regions(&self) -> Vec<(usize, usize)> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_MAPPED, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
            PAGE_GUARD, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
        };
        const WRITABLE: u32 = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        let (mut out, mut pos) = (Vec::new(), 0usize);
        loop {
            // SAFETY: plain data, valid when zeroed; VirtualQuery accepts any address.
            let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { VirtualQuery(pos as *const _, &mut m, size_of_val(&m)) } == 0 {
                return out; // past the last user-mode address
            }
            let (start, end) = (m.BaseAddress as usize, m.BaseAddress as usize + m.RegionSize);
            if m.State == MEM_COMMIT && m.Type != MEM_MAPPED && m.Protect & WRITABLE != 0 && m.Protect & PAGE_GUARD == 0
            {
                out.push((start, end));
            }
            pos = end;
        }
    }

    fn read(&mut self, pos: usize, buf: &mut [u8]) -> bool {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: `buf` is valid for its length; an unreadable source fails instead of faulting.
        unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                pos as *const _,
                buf.as_mut_ptr().cast(),
                buf.len(),
                std::ptr::null_mut(),
            ) != 0
        }
    }
}

struct Scanner {
    buf: Vec<u8>,
    mem: Memory,
}

impl Scanner {
    fn new() -> Self {
        Self { buf: vec![0; CHUNK], mem: Memory::open() }
    }

    /// Addresses of each needle in every private writable mapping: heap, anonymous arenas and
    /// worker-thread stacks. The scan buffer itself is left out. One pass for all needles.
    fn find<const N: usize>(&mut self, needles: [&[u8]; N]) -> [Vec<usize>; N] {
        let buf_start = self.buf.as_ptr() as usize;
        let buf_end = buf_start + self.buf.len();
        let overlap = needles.iter().map(|n| n.len()).max().unwrap() - 1;
        let mut first = [false; 256];
        needles.iter().for_each(|n| first[n[0] as usize] = true);
        let mut hits = [const { Vec::new() }; N];
        for (start, end) in self.mem.regions() {
            let (mut pos, mut carry) = (start, 0usize);
            while pos < end {
                let n = (end - pos).min(CHUNK - carry);
                if !self.mem.read(pos, &mut self.buf[carry..carry + n]) {
                    break; // a guard page or an unreadable mapping
                }
                let (filled, base) = (carry + n, pos - carry);
                for (i, &byte) in self.buf[..filled].iter().enumerate() {
                    if !first[byte as usize] || (buf_start..buf_end).contains(&(base + i)) {
                        continue;
                    }
                    for (needle, found) in needles.iter().zip(&mut hits) {
                        // A match that ends inside the carried tail was counted with the last chunk.
                        if i + needle.len() > carry && self.buf[i..filled].starts_with(needle) {
                            found.push(base + i);
                        }
                    }
                }
                pos += n;
                // Keep the tail so a needle straddling two chunks is still found.
                carry = overlap.min(filled);
                self.buf.copy_within(filled - carry..filled, 0);
            }
        }
        hits
    }
}

/// Runs `f` on a thread of its own that then stays alive, idle, like a connection thread
/// between two requests: glibc drops a stack's pages when its thread exits, which would hide
/// whatever `f` left there.
fn on_live_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        tx.send(f()).unwrap();
        loop {
            thread::park();
        }
    });
    rx.recv().unwrap()
}

static CONFIG: OnceLock<Config> = OnceLock::new();

/// Every secret as it exists in memory, and how many copies an unlocked agent may hold.
const SECRETS: [(&str, &[u8], usize); 6] = [
    ("X25519 key", &RAW_KEY, 1),
    ("PQ seed", &PQ_SEED, 1),
    ("PQ-derived ML-KEM seed", &PQ_MLKEM_D, 0),
    ("PQ-derived X25519 key", &PQ_X25519, 0),
    ("PQ-derived ML-KEM secret vector", &PQ_MLKEM_S, 0),
    ("passphrase", PASSPHRASE.as_bytes(), 0),
];

#[test]
fn only_the_locked_vector_holds_the_keys() {
    let dir = std::env::temp_dir().join(format!("age-agent-memory-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("identities");
    {
        let e = age::Encryptor::with_user_passphrase(SecretString::from(PASSPHRASE));
        let mut buf = Vec::new();
        let mut w = e.wrap_output(&mut buf).unwrap();
        w.write_all(b"# created: by tests/memory.rs\n").unwrap();
        for line in [SECRET_LINE, PQ_SECRET_LINE] {
            w.write_all(line.as_bytes()).unwrap();
            w.write_all(b"\n").unwrap();
        }
        w.finish().unwrap();
        fs::write(&path, buf).unwrap();
    }
    let mut sc = Scanner::new();
    let needles = [
        SECRETS[0].1,
        SECRETS[1].1,
        SECRETS[2].1,
        SECRETS[3].1,
        SECRETS[4].1,
        SECRETS[5].1,
        SECRET_LINE.as_bytes(),
        PQ_SECRET_LINE.as_bytes(),
    ];
    // The encryptor above buffered the plaintext; whatever it left is this harness's noise,
    // measured here so only the daemon path's additions are judged below.
    let before = sc.find(needles);
    for (hits, (what, ..)) in before.iter().zip(&SECRETS[..5]) {
        assert!(hits.is_empty(), "harness left a copy of the {what} before any age-agent code ran");
    }
    let mut check = |when: &str, unlocked: bool| {
        let hits = sc.find(needles);
        for (hits, (what, _, copies)) in hits.iter().zip(&SECRETS) {
            assert_eq!(hits.len(), if unlocked { *copies } else { 0 }, "copies of the {what} {when}");
        }
        for (now, before) in hits[6..].iter().zip(&before[6..]) {
            assert!(now.len() <= before.len(), "the decrypted identity text was left in memory {when}");
        }
        hits
    };

    // Exactly what Daemon::unlock does, on a thread of its own like a connection thread.
    let (session, region) = on_live_thread({
        let path = path.clone();
        move || {
            let pass = SecretString::from(PASSPHRASE);
            let all = identities::load_all(&[path], Some(&pass)).unwrap();
            assert_eq!(all.len(), 2);
            // The range `Session::new` locks; moving the Vec does not move its buffer.
            let region = all.as_ptr() as usize..all.as_ptr() as usize + size_of_val(&all[..]);
            (Session::new(all, Instant::now(), Duration::from_secs(900), Duration::from_secs(28800)), region)
        }
    });
    let hits = check("while unlocked", true);
    for a in hits[..2].iter().flatten() {
        assert!(region.contains(a) && region.contains(&(a + 31)), "a key lives outside the locked vector");
    }
    drop(session);
    check("after the lock", false);

    // The same through the daemon, with one unwrap per key type, each on its own thread.
    CONFIG
        .set(Config {
            identities: vec![IdentityEntry { file: path.display().to_string(), refs: vec![] }],
            ..Config::default()
        })
        .unwrap();
    let daemon: &Daemon =
        Box::leak(Box::new(Daemon::new(dir.join("unused.sock"), || Ok(CONFIG.get().unwrap().clone()))));
    let unlock = Request::Unlock { passphrase: SecretString::from(PASSPHRASE), timeout_s: None, epoch: None };
    assert_eq!(on_live_thread(move || daemon.handle(unlock)), Response::ok());
    let recipients = daemon.status(Instant::now()).recipients;
    let refs: Vec<_> = recipients.iter().map(|r| stub::ref_hex(&stub::reference(r))).collect();
    #[allow(deprecated)] // classic recipients must keep working
    let to: [Box<dyn Recipient>; 2] = [
        Box::new(recipients[0].parse::<age::x25519::Recipient>().unwrap()),
        Box::new(recipients[1].parse::<age::pq::Recipient>().unwrap()),
    ];
    for r in to {
        let file_key = FileKey::new(Box::new([7; 16]));
        let stanzas = r.wrap_file_key(&file_key).unwrap().0;
        let stanzas =
            stanzas.into_iter().map(|s| WireStanza { kind: s.tag, args: s.args, body: B64.encode(&s.body) }).collect();
        let req = Request::Unwrap { refs: refs.clone(), stanzas };
        let Response::FileKey { file_key: got } = on_live_thread(move || daemon.handle(req)) else {
            panic!("unwrap failed")
        };
        assert_eq!(*got, B64.encode(file_key.expose_secret()));
        check("after an unwrap", true);
    }
    daemon.lock();
    check("after an unwrap and the lock", false);
    let _ = fs::remove_dir_all(&dir);
}
