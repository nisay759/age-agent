//! Reading at-rest identity files, plain or passphrase-encrypted.

use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

use age::DecryptError;
use age::secrecy::{ExposeSecret, SecretString};
use age::{Decryptor, pq, x25519};
use age_core::format::{FileKey, Stanza};
use zeroize::Zeroizing;

use crate::stub::{self, Ref};

const ENCRYPTED_MAGIC: &[u8] = b"age-encryption.org/";
const ARMOR_MAGIC: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE";

/// A software identity the agent can hold. Both key types keep their secret (32 bytes) inline
/// and wipe it on drop; the PQ one also points to its public key on the heap. Never box a
/// variant: its secret would leave the region the daemon locks (SEC-1, `tests/memory.rs`).
pub enum Identity {
    X25519(x25519::Identity),
    Pq(pq::Identity),
}

impl Identity {
    /// Errors name the kind of line and never quote it: it may hold a secret.
    fn parse(line: &str) -> Result<Self, String> {
        let is = |prefix: &str| line.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix));
        if is("AGE-SECRET-KEY-PQ-1") {
            pq::Identity::from_str(line).map(Self::Pq).map_err(|e| format!("invalid AGE-SECRET-KEY-PQ-1 identity: {e}"))
        } else if is("AGE-SECRET-KEY-1") {
            x25519::Identity::from_str(line)
                .map(Self::X25519)
                .map_err(|e| format!("invalid AGE-SECRET-KEY-1 identity: {e}"))
        } else if is("AGE-PLUGIN-") {
            Err("unsupported identity: AGE-PLUGIN- (plugin identities cannot be cached)".into())
        } else if is("AGE-SECRET-KEY-") {
            Err("unsupported identity: unknown AGE-SECRET-KEY- type".into())
        } else if is("-----BEGIN ") {
            Err("unsupported identity: PEM or SSH key".into())
        } else if is("age1") {
            Err("not an identity: age1 recipient".into())
        } else {
            Err("not an age identity".into())
        }
    }

    fn recipient(&self) -> String {
        match self {
            Self::X25519(i) => i.to_public().to_string(),
            Self::Pq(i) => i.to_public().to_string(),
        }
    }
}

/// DEC-1: each key type answers only its own stanza type (`X25519`, `mlkem768x25519`) and
/// returns `None` for any other, or an error when a stanza of its own type is malformed.
impl age::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        match self {
            Self::X25519(i) => i.unwrap_stanza(stanza),
            Self::Pq(i) => i.unwrap_stanza(stanza),
        }
    }
}

pub struct Loaded {
    pub reference: Ref,
    pub recipient: String,
    pub identity: Identity,
}

#[derive(Debug)]
pub enum LoadError {
    BadPassphrase,
    Other(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::BadPassphrase => f.write_str("wrong passphrase"),
            LoadError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for LoadError {}

/// The text of an identity file, decrypted when needed. Zeroized on drop.
pub type Plaintext = Zeroizing<Vec<u8>>;

/// Whether the file needs a passphrase. A plain identity file needs none.
pub fn is_encrypted(path: &Path) -> io::Result<bool> {
    let mut head = Vec::new();
    std::fs::File::open(path)?.take(ARMOR_MAGIC.len() as u64).read_to_end(&mut head)?;
    Ok(head.starts_with(ENCRYPTED_MAGIC) || head.starts_with(ARMOR_MAGIC))
}

/// Whether the file is encrypted or has a private key line, i.e. is no plugin stub file.
pub fn holds_secrets(path: &Path) -> io::Result<bool> {
    let text = Zeroizing::new(std::fs::read(path)?);
    let is_key = |l: &[u8]| l.get(..15).is_some_and(|p| p.eq_ignore_ascii_case(b"AGE-SECRET-KEY-"));
    Ok(is_encrypted(path)? || identity_lines(&text).any(|(_, l)| is_key(l)))
}

/// Reads and, when needed, decrypts an identity file. The passphrase is only used here.
pub fn read(path: &Path, passphrase: Option<&SecretString>) -> Result<Plaintext, LoadError> {
    let other = |e: &dyn std::fmt::Display| LoadError::Other(format!("{}: {e}", path.display()));
    let data = std::fs::read(path).map_err(|e| other(&e))?;
    if !(data.starts_with(ENCRYPTED_MAGIC) || data.starts_with(ARMOR_MAGIC)) {
        return Ok(Zeroizing::new(data));
    }
    let pass = passphrase.ok_or_else(|| other(&"identity file is encrypted"))?;
    let reader = age::armor::ArmoredReader::new(data.as_slice());
    let decryptor = Decryptor::new(reader).map_err(|e| other(&e))?;
    let scrypt = age::scrypt::Identity::new(SecretString::from(pass.expose_secret().to_owned()));
    let mut stream = decryptor.decrypt(std::iter::once(&scrypt as &dyn age::Identity)).map_err(|e| match e {
        age::DecryptError::DecryptionFailed | age::DecryptError::KeyDecryptionFailed => LoadError::BadPassphrase,
        e => other(&e),
    })?;
    // Sized up front: the plaintext is always shorter than the ciphertext, so `read_to_end`
    // never grows the buffer and leaves no partial copy of the decrypted text behind.
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    stream.read_to_end(&mut out).map_err(|e| other(&e))?;
    Ok(out)
}

/// Identity lines with their 1-based line numbers.
fn identity_lines(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let lines = text.split(|&b| b == b'\n').map(|l| l.trim_ascii());
    (1..).zip(lines).filter(|(_, l)| !l.is_empty() && !l.starts_with(b"#"))
}

/// How many identities `parse_into` would push for this text.
pub fn count(text: &[u8]) -> usize {
    identity_lines(text).count()
}

/// Parses every identity line into `out`. The caller sizes `out` with `count` first: a
/// reallocation would move the identities and leave an unzeroized copy in the freed buffer.
/// Never inlined: its frame holds each identity before the push, and only frames below the
/// caller of `stack_zero` are scrubbed.
#[inline(never)]
pub fn parse_into(text: &[u8], out: &mut Vec<Loaded>) -> io::Result<()> {
    for (n, line) in identity_lines(text) {
        let identity = std::str::from_utf8(line)
            .map_err(|_| "not an age identity".to_string())
            .and_then(Identity::parse)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("line {n}: {e}")))?;
        let recipient = identity.recipient();
        out.push(Loaded { reference: stub::reference(&recipient), recipient, identity });
    }
    Ok(())
}

/// Decrypts (when needed) and parses one identity file.
pub fn load(path: &Path, passphrase: Option<&SecretString>) -> Result<Vec<Loaded>, LoadError> {
    load_all(std::slice::from_ref(&path.to_path_buf()), passphrase)
}

/// Loads every file into one exactly-sized allocation that is never grown, shrunk or moved
/// afterwards, so the only heap copy of each identity is the one the daemon locks and
/// zeroizes (SEC-1). Stack frames used while parsing are scrubbed before returning.
pub fn load_all(paths: &[std::path::PathBuf], passphrase: Option<&SecretString>) -> Result<Vec<Loaded>, LoadError> {
    let mut texts = Vec::with_capacity(paths.len());
    for path in paths {
        texts.push((path, read(path, passphrase)?));
    }
    let mut out = Vec::with_capacity(texts.iter().map(|(_, t)| count(t)).sum());
    for (path, text) in &texts {
        parse_into(text, &mut out).map_err(|e| LoadError::Other(format!("{}: {e}", path.display())))?;
    }
    drop(texts);
    crate::sys::stack_zero();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("age-agent-test-{}-{name}", std::process::id()));
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    #[allow(deprecated)] // classic identities must keep working
    fn plain_and_encrypted() {
        let id = x25519::Identity::generate();
        let secret = id.to_string();
        let text = format!("# created: now\n{}\n", secret.expose_secret());

        let plain = tmp("plain", text.as_bytes());
        assert!(!is_encrypted(&plain).unwrap());
        let got = load(&plain, None).unwrap();
        assert_eq!(got[0].recipient, id.to_public().to_string());

        let enc = {
            let e = age::Encryptor::with_user_passphrase(SecretString::from("hunter2".to_owned()));
            let mut buf = Vec::new();
            let mut w = e.wrap_output(&mut buf).unwrap();
            w.write_all(text.as_bytes()).unwrap();
            w.finish().unwrap();
            tmp("enc", &buf)
        };
        assert!(is_encrypted(&enc).unwrap());
        let good = SecretString::from("hunter2".to_owned());
        let bad = SecretString::from("nope".to_owned());
        assert_eq!(load(&enc, Some(&good)).unwrap().len(), 1);
        assert!(matches!(load(&enc, Some(&bad)), Err(LoadError::BadPassphrase)));
        assert!(matches!(load(&enc, None), Err(LoadError::Other(_))));

        // A plain file never needs the passphrase, so a mixed set loads with one allocation.
        let all = load_all(&[plain.clone(), enc.clone()], Some(&good)).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all.capacity(), 2);
        let _ = std::fs::remove_file(plain);
        let _ = std::fs::remove_file(enc);
    }

    /// The same fixed test identity as in `tests/memory.rs`.
    const CLASSIC: &str = "AGE-SECRET-KEY-12PU633A3M9LCHAHEGN29MAS0AVFXT74CW0E2QKPQPVE0Y7PQCP7QT65ZWP";

    fn parse(text: &str) -> io::Result<Vec<Loaded>> {
        let n = count(text.as_bytes());
        let mut out = Vec::with_capacity(n);
        parse_into(text.as_bytes(), &mut out)?;
        assert_eq!((out.len(), out.capacity()), (n, n), "sized once, never grown (SEC-1)");
        Ok(out)
    }

    #[test]
    fn classic_pq_and_mixed_files() {
        let pq = pq::Identity::generate();
        let (secret, recipient) = (pq.to_string(), pq.to_public().to_string());
        let pq_line = secret.expose_secret();
        assert!(pq_line.starts_with("AGE-SECRET-KEY-PQ-1") && recipient.starts_with("age1pq1"));

        let only_classic = parse(&format!("# c\n\n  {CLASSIC}\r\n# tail")).unwrap();
        assert!(matches!(only_classic[..], [Loaded { identity: Identity::X25519(_), .. }]));
        let only_pq = parse(&format!("{pq_line}\n")).unwrap();
        assert!(matches!(only_pq[..], [Loaded { identity: Identity::Pq(_), .. }]));
        assert_eq!(only_pq[0].recipient, recipient);

        let mixed = parse(&format!("# public key: {recipient}\n{pq_line}\n# old\n{CLASSIC}\n")).unwrap();
        assert!(matches!(mixed[0].identity, Identity::Pq(_)));
        assert!(matches!(mixed[1].identity, Identity::X25519(_)));
        for l in &mixed {
            assert_eq!(l.reference, stub::reference(&l.recipient));
            assert_eq!(stub::decode(&stub::encode(&l.reference)), Ok(l.reference));
        }
        assert_eq!(mixed[1].recipient, only_classic[0].recipient);
    }

    /// Every rejected line is named by kind and number, and never quoted.
    #[test]
    fn bad_lines_are_named_not_quoted() {
        let pq = pq::Identity::generate().to_string();
        let mut typo = pq.expose_secret().to_owned();
        let last = if typo.ends_with('Q') { "P" } else { "Q" };
        typo.replace_range(typo.len() - 1.., last);
        for (line, kind) in [
            ("AGE-SECRET-KEY-PQ-1NOPESECRET", "invalid AGE-SECRET-KEY-PQ-1 identity"),
            (typo.as_str(), "invalid AGE-SECRET-KEY-PQ-1 identity"),
            ("AGE-SECRET-KEY-1NOPESECRET", "invalid AGE-SECRET-KEY-1 identity"),
            ("AGE-SECRET-KEY-NEW-1NOPESECRET", "unknown AGE-SECRET-KEY- type"),
            ("AGE-PLUGIN-YUBIKEY-1NOPESECRET", "AGE-PLUGIN-"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "PEM or SSH key"),
            ("age1nopesecret", "age1 recipient"),
            ("NOPESECRET", "not an age identity"),
            ("é\u{fffd}NOPESECRET", "not an age identity"),
        ] {
            let e = parse(&format!("# comment\n{CLASSIC}\n{line}\n")).err().expect(line).to_string();
            assert!(e.starts_with("line 3: ") && e.contains(kind), "{e}");
            assert!(!e.to_uppercase().contains("NOPESECRET") && !e.contains(line), "{e}");
        }
        assert!(parse_into(b"\xff\xfe\n", &mut Vec::new()).is_err());
    }

    /// DEC-1: stanzas go to identities of their own type only.
    #[test]
    fn unwrap_dispatches_on_the_stanza_type() {
        use age::{Identity as _, Recipient as _};
        let pq = pq::Identity::generate();
        let ids = parse(&format!("{CLASSIC}\n{}\n", pq.to_string().expose_secret())).unwrap();
        let (classic, post) = (&ids[0].identity, &ids[1].identity);
        let key = FileKey::new(Box::new([9; 16]));
        let Identity::X25519(c) = classic else { panic!() };
        let for_classic = c.to_public().wrap_file_key(&key).unwrap().0;
        let for_pq = pq.to_public().wrap_file_key(&key).unwrap().0;
        assert_eq!((for_classic[0].tag.as_str(), for_pq[0].tag.as_str()), ("X25519", "mlkem768x25519"));

        let opens = |id: &Identity, s: &[Stanza]| id.unwrap_stanzas(s).map(|r| *r.unwrap().expose_secret());
        assert_eq!(opens(classic, &for_classic), Some([9; 16]));
        assert_eq!(opens(post, &for_pq), Some([9; 16]));
        assert_eq!(opens(classic, &for_pq), None);
        assert_eq!(opens(post, &for_classic), None);

        // The right stanza is found among others, in any order; another key's stanza is skipped.
        let other = pq::Identity::generate().to_public().wrap_file_key(&key).unwrap().0;
        let grease = [Stanza { tag: "x-grease".into(), args: vec![], body: vec![1] }];
        let header = |parts: &[&[Stanza]]| -> Vec<Stanza> {
            let copy = |s: &Stanza| Stanza { tag: s.tag.clone(), args: s.args.clone(), body: s.body.clone() };
            parts.iter().copied().flatten().map(copy).collect()
        };
        let all = header(&[&grease, &other, &for_classic, &for_pq]);
        assert_eq!(opens(classic, &all), Some([9; 16]));
        assert_eq!(opens(post, &all), Some([9; 16]));
        assert_eq!(opens(post, &header(&[&grease, &other])), None);

        // Malformed known stanzas are errors for their own type, invisible to the other.
        let mut bad_pq = for_pq;
        bad_pq[0].args[0].pop();
        assert!(matches!(post.unwrap_stanzas(&bad_pq), Some(Err(DecryptError::InvalidHeader))));
        assert!(classic.unwrap_stanzas(&bad_pq).is_none());
        let mut bad_classic = for_classic;
        bad_classic[0].body.pop();
        assert!(matches!(classic.unwrap_stanzas(&bad_classic), Some(Err(DecryptError::InvalidHeader))));
        assert!(post.unwrap_stanzas(&bad_classic).is_none());
    }
}
