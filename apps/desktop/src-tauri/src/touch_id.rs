//! Touch ID unlock on macOS: the optional convenience unlock of ADR-005 and plan section 4.2,
//! off unless the user turns it on in Settings and then chooses it for an item.
//!
//! An item's password is sealed with a Secure Enclave key that only works on this Mac, while
//! it's unlocked, after Touch ID with the fingerprints enrolled at the time
//! (`native/macos-touchid`). The sealed form is a file per item in `<data dir>/touch-id`,
//! private to the user. It's bound to the item's package ID, so it can't be used for another
//! item. Adding or removing a fingerprint ends every seal: the item then asks for its password
//! again.
//!
//! A seal ends when it no longer opens its item. It keeps the SHA-256 of the item's key file
//! from when it was made, and the key file changes with every password change: a seal made
//! for another key file (the password was changed from the CLI, by recovery or on another
//! device) is forgotten before Touch ID is asked. A seal without that digest (older, or made
//! while the key file couldn't be read) gets it the next time its password opens the item. A
//! password the controller refuses forgets its seal too, and so does a complete list of known
//! items without the item (its package was deleted, or its launcher is gone).
//!
//! Nothing here holds a password longer than 1 request. Passwords travel to the helper only
//! on its stdin and stdout, and are written and read in buffers made in advance and wiped
//! after use, without a JSON library's copies in between.

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use lockwell_core::layout::PackageLayout;
use lockwell_core::{ErrorCode, LwError, LwResult, PackageId, Secret};
use lockwell_engine_api::MASTERKEY_FILE;
use lockwell_platform::{AppDirs, ensure_private_dir};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

/// The helper program next to the desktop app.
const HELPER: &str = "lockwell-touchid";
/// Folder of the sealed passwords, in the data folder.
const STORE_DIR: &str = "touch-id";
/// The longest answer read from the helper. A sealed record has about 1 KiB, and a password
/// at most 1 KiB, 6 times that when every character is escaped.
const MAX_OUTPUT: usize = 64 * 1024;
/// The largest key file read for its digest. Cryptomator's has about 400 bytes.
const MAX_KEY_FILE: u64 = 64 * 1024;
/// `open(2)` flags from macOS's `<sys/fcntl.h>`: don't wait on a FIFO, don't follow a link.
const O_NONBLOCK: i32 = 0x0004;
const O_NOFOLLOW: i32 = 0x0100;

/// The identity a seal is bound to.
fn aad(package: &PackageId) -> String {
    format!("lockwell touch id v1|{}", package.to_canonical())
}

/// What opening a seal gave. `Debug` shows no password: `Secret`'s is redacted.
#[derive(Debug)]
pub enum Recall {
    Password(Secret),
    /// The user cancelled Touch ID.
    Cancelled,
    /// The seal can't be opened on this Mac any more (fingerprints changed). It's forgotten.
    Reset,
    /// The item's password changed since the seal was made. It's forgotten, without asking
    /// for Touch ID.
    Changed,
    /// Touch ID isn't available right now (no fingerprint, too many tries).
    Unavailable,
}

/// What's kept for 1 item: the helper's sealed record, and the digest of the item's key file
/// when it was sealed ([`key_file_digest`]).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Kept {
    /// `None` when the key file couldn't be read then. Such a seal ends only when its password
    /// is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_file: Option<String>,
    sealed: serde_json::Value,
}

impl Kept {
    /// A kept seal, or one from before key file digests (the helper's record alone). `None`
    /// for a damaged file.
    fn parse(bytes: &[u8]) -> Option<Kept> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if value.get("sealed").is_some() {
            serde_json::from_value(value).ok()
        } else {
            value.is_object().then_some(Kept { key_file: None, sealed: value })
        }
    }

    /// The seal holds a password from before the key file changed to `key_file`. Without
    /// both digests nothing can be compared.
    fn outdated(&self, key_file: Option<&str>) -> bool {
        matches!((self.key_file.as_deref(), key_file), (Some(then), Some(now)) if then != now)
    }
}

/// SHA-256 (hex) of the key file of the item with `launcher` and `package`
/// (`.lockwell-data/<package>/vault/masterkey.cryptomator` beside the launcher). It changes
/// with every password change, and it holds no secret: the keys in it are wrapped with the
/// password. `None` when it can't be read, or isn't a plain file of a sensible size.
pub fn key_file_digest(launcher: &Path, package: &PackageId) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = launcher.parent().filter(|parent| !parent.as_os_str().is_empty())?;
    let path = PackageLayout::new(parent, *package).vault_dir.join(MASTERKEY_FILE);
    let file = std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK | O_NOFOLLOW).open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_KEY_FILE {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_KEY_FILE).then(|| hex::encode(Sha256::digest(&bytes)))
}

/// The sealed passwords of 1 user.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn for_dirs(dirs: &AppDirs) -> Self {
        Self { dir: dirs.data_dir.join(STORE_DIR) }
    }

    fn file(&self, package: &PackageId) -> PathBuf {
        self.dir.join(format!("{}.json", package.to_canonical()))
    }

    pub fn enrolled(&self, package: &PackageId) -> bool {
        self.file(package).is_file()
    }

    /// Whether `package` has a seal for the key file it has now (`key_file`, from
    /// [`key_file_digest`]). A seal made for another key file holds an old password: it's
    /// forgotten. One that can't be compared stays.
    pub fn current(&self, package: &PackageId, key_file: Option<&str>) -> bool {
        match self.read(package) {
            Ok(None) => false,
            Ok(Some(bytes)) => match Kept::parse(&bytes) {
                Some(kept) if kept.outdated(key_file) => {
                    let _ = self.forget(package);
                    false
                }
                // A damaged seal is forgotten when it's used.
                _ => true,
            },
            Err(_) => true,
        }
    }

    /// Keep `key_file` with a seal that has no key file digest yet (made before digests were
    /// kept, or while the key file couldn't be read), once its password opened the item: the
    /// key file it opened is that one.
    pub fn add_key_file(&self, package: &PackageId, key_file: Option<String>) -> LwResult<()> {
        let (Some(key_file), Some(bytes)) = (key_file, self.read(package)?) else { return Ok(()) };
        match Kept::parse(&bytes) {
            Some(Kept { key_file: None, sealed }) => self.write(package, &Kept { key_file: Some(key_file), sealed }),
            _ => Ok(()),
        }
    }

    /// True when any item has a seal.
    pub fn any(&self) -> bool {
        std::fs::read_dir(&self.dir).is_ok_and(|mut entries| entries.next().is_some())
    }

    fn read(&self, package: &PackageId) -> LwResult<Option<Vec<u8>>> {
        match std::fs::read(self.file(package)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "reading the Touch ID seal", &e)),
        }
    }

    /// Writes a seal through a temporary file and a rename, private to the user.
    fn write(&self, package: &PackageId, kept: &Kept) -> LwResult<()> {
        let sealed = serde_json::to_vec(kept).map_err(|_| LwError::internal("couldn't prepare the Touch ID seal"))?;
        ensure_private_dir(&self.dir)?;
        let target = self.file(package);
        let temp = self.dir.join(format!(".{}.tmp-{}", package.to_canonical(), std::process::id()));
        let fail = |e: std::io::Error| LwError::from_io(ErrorCode::PermissionDenied, "saving the Touch ID seal", &e);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&temp).and_then(|mut file| {
            file.write_all(&sealed)?;
            file.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&temp, &target)) {
            let _ = std::fs::remove_file(&temp);
            return Err(fail(e));
        }
        Ok(())
    }

    pub fn forget(&self, package: &PackageId) -> LwResult<()> {
        match std::fs::remove_file(self.file(package)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "forgetting the Touch ID seal", &e)),
        }
    }

    /// Forgets the seal of every package that isn't in `known`, the controller's complete
    /// list of known items: a package deleted from the CLI or by recovery leaves that list
    /// (its row goes, or its launcher is found gone). Returns how many were forgotten.
    pub fn forget_except(&self, known: &HashSet<PackageId>) -> LwResult<usize> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(LwError::from_io(ErrorCode::PermissionDenied, "listing the Touch ID seals", &e)),
        };
        let mut forgotten = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(package) =
                name.to_str().and_then(|name| name.strip_suffix(".json")).and_then(|id| PackageId::parse(id).ok())
            else {
                continue;
            };
            if !known.contains(&package) {
                self.forget(&package)?;
                forgotten += 1;
            }
        }
        Ok(forgotten)
    }

    /// Forgets every seal, when the setting is turned off.
    pub fn forget_all(&self) -> LwResult<()> {
        match std::fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "forgetting the Touch ID seals", &e)),
        }
    }
}

/// The `lockwell-touchid` helper.
pub struct Helper {
    program: PathBuf,
}

#[derive(Serialize)]
struct OpenInput<'a> {
    aad: &'a str,
    reason: &'a str,
    sealed: serde_json::Value,
}

#[derive(Deserialize)]
struct Status {
    available: bool,
}

impl Helper {
    /// The helper next to this program, if it's there (only in the macOS app bundle).
    pub fn beside_this_program() -> Option<Self> {
        let program = std::env::current_exe().ok()?.with_file_name(HELPER);
        program.is_file().then_some(Self { program })
    }

    #[cfg(test)]
    fn at(program: &std::path::Path) -> Self {
        Self { program: program.to_path_buf() }
    }

    /// Touch ID with at least 1 fingerprint and a Secure Enclave.
    pub fn available(&self) -> bool {
        self.run("status", &[])
            .ok()
            .filter(|(code, _)| *code == 0)
            .is_some_and(|(_, out)| serde_json::from_slice::<Status>(&out).is_ok_and(|status| status.available))
    }

    /// Seals `password` for `package` and keeps it in `store`, with `key_file`, the digest
    /// of the item's key file now ([`key_file_digest`]). No Touch ID prompt.
    pub fn remember(
        &self,
        store: &Store,
        package: &PackageId,
        password: &Secret,
        key_file: Option<String>,
    ) -> LwResult<()> {
        let input = seal_request(&aad(package), password);
        match self.run("seal", &input)? {
            (0, sealed) => {
                let sealed = serde_json::from_slice(&sealed)
                    .map_err(|_| LwError::internal("Touch ID gave a seal Lockwell can't read"))?;
                store.write(package, &Kept { key_file, sealed })
            }
            (4, _) => Err(LwError::new(ErrorCode::DependencyMissing, "Touch ID isn't available on this Mac")),
            _ => Err(LwError::internal("Touch ID couldn't seal the password")),
        }
    }

    /// Asks for Touch ID and opens the seal of `package`. `reason` finishes the system's
    /// sentence "Lockwell is trying to ...". `key_file` is the digest of the item's key file
    /// now: a seal made for another one is forgotten without a prompt ([`Recall::Changed`]).
    /// A seal that can't be opened any more is forgotten.
    pub fn recall(&self, store: &Store, package: &PackageId, reason: &str, key_file: Option<&str>) -> LwResult<Recall> {
        let Some(kept) = store.read(package)? else {
            return Err(LwError::new(ErrorCode::InvalidSelection, "Touch ID isn't set up for this item"));
        };
        let Some(kept) = Kept::parse(&kept) else {
            store.forget(package)?;
            return Ok(Recall::Reset);
        };
        if kept.outdated(key_file) {
            store.forget(package)?;
            return Ok(Recall::Changed);
        }
        let aad = aad(package);
        let input = serde_json::to_vec(&OpenInput { aad: &aad, reason, sealed: kept.sealed })
            .map_err(|_| LwError::internal("couldn't prepare the Touch ID request"))?;
        let (code, output) = self.run("open", &input)?;
        match code {
            0 => Ok(Recall::Password(opened_secret(&output)?)),
            2 => Ok(Recall::Cancelled),
            3 => {
                store.forget(package)?;
                Ok(Recall::Reset)
            }
            4 => Ok(Recall::Unavailable),
            _ => Err(LwError::internal("Touch ID couldn't open the sealed password")),
        }
    }

    /// Runs the helper with `input` on stdin. Its exit code and stdout, in a buffer that's
    /// wiped on drop.
    fn run(&self, command: &str, input: &[u8]) -> LwResult<(i32, Zeroizing<Vec<u8>>)> {
        let mut child = Command::new(&self.program)
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "starting the Touch ID helper", &e))?;
        let output = exchange(&mut child, input);
        if output.is_err() {
            let _ = child.kill();
        }
        let status =
            child.wait().map_err(|e| LwError::from_io(ErrorCode::Internal, "waiting for the Touch ID helper", &e))?;
        Ok((status.code().unwrap_or(1), output?))
    }
}

/// Writes `input` to the child's stdin and closes it, then reads its stdout into 1 buffer of
/// [`MAX_OUTPUT`] bytes made in advance. A growing buffer would leave an unwiped copy of the
/// answer (a password) behind each time it moves.
fn exchange(child: &mut Child, input: &[u8]) -> LwResult<Zeroizing<Vec<u8>>> {
    let talk = |e: std::io::Error| LwError::from_io(ErrorCode::Internal, "talking to the Touch ID helper", &e);
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).map_err(talk)?;
    }
    let mut output = Zeroizing::new(vec![0u8; MAX_OUTPUT]);
    let mut filled = 0;
    if let Some(mut stdout) = child.stdout.take() {
        loop {
            if filled == output.len() {
                return Err(LwError::internal("the Touch ID helper's answer is too long"));
            }
            match stdout.read(&mut output[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(talk(e)),
            }
        }
    }
    output.truncate(filled);
    Ok(output)
}

/// `{"aad":"<aad>","secret":"<password>"}` for the helper, written straight into 1 buffer of
/// the exact size, which is wiped on drop. `"` and `\` get a backslash, control characters
/// become `\u00XX`, and everything else (UTF-8 included) stays as it is.
fn seal_request(aad: &str, password: &Secret) -> Zeroizing<Vec<u8>> {
    const OPEN: &[u8] = br#"{"aad":""#;
    const MIDDLE: &[u8] = br#"","secret":""#;
    const CLOSE: &[u8] = br#""}"#;
    let (aad, password) = (aad.as_bytes(), password.expose_bytes());
    let size = OPEN.len() + escaped_len(aad) + MIDDLE.len() + escaped_len(password) + CLOSE.len();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    let capacity = out.capacity();
    out.extend_from_slice(OPEN);
    escape_into(&mut out, aad);
    out.extend_from_slice(MIDDLE);
    escape_into(&mut out, password);
    out.extend_from_slice(CLOSE);
    debug_assert_eq!((out.len(), out.capacity()), (size, capacity), "the buffer never grew");
    out
}

/// The length of `text` as the inside of a JSON string ([`escape_into`]).
fn escaped_len(text: &[u8]) -> usize {
    text.iter()
        .map(|byte| match byte {
            b'"' | b'\\' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

/// Appends `text` as the inside of a JSON string, 1 byte at a time.
fn escape_into(out: &mut Vec<u8>, text: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in text {
        match byte {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(byte);
            }
            0..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0xf)]);
            }
            _ => out.push(byte),
        }
    }
}

/// The password in the helper's answer, `{"secret":"..."}` as Swift's `JSONEncoder` writes it
/// (`\/` and `\uXXXX` escapes included), unescaped straight into the buffer the [`Secret`]
/// keeps. It's never longer than its escaped form, so that buffer never grows.
fn opened_secret(answer: &[u8]) -> LwResult<Secret> {
    let unreadable = || LwError::internal("Touch ID gave an answer Lockwell can't read");
    let rest = [b"{".as_slice(), br#""secret""#, b":", b"\""]
        .into_iter()
        .try_fold(answer, |rest, token| skip_space(rest).strip_prefix(token))
        .ok_or_else(unreadable)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(rest.len()));
    let capacity = secret.capacity();
    let mut at = 0;
    loop {
        let byte = *rest.get(at).ok_or_else(unreadable)?;
        at += 1;
        match byte {
            b'"' => break,
            b'\\' => {
                let escape = *rest.get(at).ok_or_else(unreadable)?;
                at += 1;
                match escape {
                    b'"' | b'\\' | b'/' => secret.push(escape),
                    b'b' => secret.push(0x08),
                    b'f' => secret.push(0x0c),
                    b'n' => secret.push(b'\n'),
                    b'r' => secret.push(b'\r'),
                    b't' => secret.push(b'\t'),
                    b'u' => {
                        let first = hex4(rest.get(at..at + 4)).ok_or_else(unreadable)?;
                        at += 4;
                        let scalar = match first {
                            0xd800..=0xdbff => {
                                // A high surrogate: its low half must follow.
                                if rest.get(at..at + 2) != Some(b"\\u".as_slice()) {
                                    return Err(unreadable());
                                }
                                let low = hex4(rest.get(at + 2..at + 6)).ok_or_else(unreadable)?;
                                at += 6;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(unreadable());
                                }
                                0x10000 + ((first - 0xd800) << 10) + (low - 0xdc00)
                            }
                            0xdc00..=0xdfff => return Err(unreadable()),
                            other => other,
                        };
                        let mut utf8 = [0u8; 4];
                        let character = char::from_u32(scalar).ok_or_else(unreadable)?;
                        secret.extend_from_slice(character.encode_utf8(&mut utf8).as_bytes());
                        utf8.zeroize();
                    }
                    _ => return Err(unreadable()),
                }
            }
            0..=0x1f => return Err(unreadable()),
            _ => secret.push(byte),
        }
    }
    let end = skip_space(&rest[at..]).strip_prefix(b"}").ok_or_else(unreadable)?;
    if !skip_space(end).is_empty() {
        return Err(unreadable());
    }
    debug_assert_eq!(secret.capacity(), capacity, "the buffer never grew");
    Secret::from_utf8_bytes(std::mem::take(&mut *secret)).map_err(|_| unreadable())
}

fn skip_space(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r')).unwrap_or(text.len());
    &text[start..]
}

/// 4 hex digits, either case.
fn hex4(digits: Option<&[u8]>) -> Option<u32> {
    digits?.iter().try_fold(0u32, |value, &digit| Some((value << 4) | char::from(digit).to_digit(16)?))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store { dir: tmp.path().join("data").join(STORE_DIR) };
        std::fs::create_dir_all(tmp.path().join("data")).unwrap();
        (tmp, store)
    }

    /// A stand-in helper: a shell script that prints `stdout`, exits with `exit` like
    /// `lockwell-touchid`, and keeps its stdin in `<dir>/<command>.in` for the test to read.
    fn fake_helper(dir: &Path, exit: i32, stdout: &str) -> Helper {
        let program = dir.join(HELPER);
        let script = format!("#!/bin/sh\ncat > \"{}/$1.in\"\nprintf '%s' '{stdout}'\nexit {exit}\n", dir.display());
        write_program(&program, &script);
        Helper::at(&program)
    }

    fn write_program(program: &Path, script: &str) {
        std::fs::write(program, script).unwrap();
        let mut perms = std::fs::metadata(program).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(program, perms).unwrap();
    }

    fn package() -> PackageId {
        PackageId::parse("11111111-2222-4333-8444-555555555555").unwrap()
    }

    fn secret(text: &str) -> Secret {
        Secret::from_string(text.into())
    }

    const SEALED: &str = r#"{"v":1,"key":"a2V5","ephemeral":"ZQ==","salt":"cw==","box":"Ym94"}"#;

    #[test]
    fn a_seal_is_private_and_bound_to_its_item_and_key_file() {
        let (tmp, store) = store();
        let helper = fake_helper(tmp.path(), 0, SEALED);
        helper.remember(&store, &package(), &secret("synthetic password"), Some("aa".into())).unwrap();
        assert!(store.enrolled(&package()) && store.any());
        let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(store.file(&package())).unwrap()).unwrap();
        let sealed: serde_json::Value = serde_json::from_str(SEALED).unwrap();
        assert_eq!(kept, serde_json::json!({ "keyFile": "aa", "sealed": sealed }));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(store.file(&package())).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&store.dir).unwrap().permissions().mode() & 0o777, 0o700);
        // The helper got the password on stdin, bound to the package.
        let sent: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("seal.in")).unwrap()).unwrap();
        assert_eq!(sent["aad"], "lockwell touch id v1|11111111-2222-4333-8444-555555555555");
        assert_eq!(sent["secret"], "synthetic password");
        let other = PackageId::parse("99999999-2222-4333-8444-555555555555").unwrap();
        assert!(!store.enrolled(&other));
        // A seal the helper can't make is no seal.
        let (_empty_tmp, empty) = self::store();
        assert!(fake_helper(tmp.path(), 0, "not json").remember(&empty, &package(), &secret("x"), None).is_err());
        assert!(!empty.enrolled(&package()));
    }

    #[test]
    fn opening_gives_the_password_or_says_why_not() {
        let (tmp, store) = store();
        fake_helper(tmp.path(), 0, r#"{"v":1}"#).remember(&store, &package(), &secret("x"), Some("aa".into())).unwrap();
        let reason = "unlock \"Finance\"";
        match fake_helper(tmp.path(), 0, r#"{"secret":"synthetic password"}"#)
            .recall(&store, &package(), reason, Some("aa"))
            .unwrap()
        {
            Recall::Password(secret) => assert_eq!(secret.expose_str(), "synthetic password"),
            other => panic!("expected the password, got {other:?}"),
        }
        let sent: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("open.in")).unwrap()).unwrap();
        assert_eq!((sent["reason"].as_str(), sent["sealed"]["v"].as_i64()), (Some(reason), Some(1)));
        assert!(matches!(
            fake_helper(tmp.path(), 2, "").recall(&store, &package(), reason, Some("aa")).unwrap(),
            Recall::Cancelled
        ));
        assert!(matches!(
            fake_helper(tmp.path(), 4, "").recall(&store, &package(), reason, None).unwrap(),
            Recall::Unavailable
        ));
        assert!(store.enrolled(&package()), "cancelling or no Touch ID right now keeps the seal");
        assert!(fake_helper(tmp.path(), 1, "").recall(&store, &package(), reason, None).is_err());
        assert!(fake_helper(tmp.path(), 0, "{}").recall(&store, &package(), reason, None).is_err(), "no password");
        assert!(matches!(
            fake_helper(tmp.path(), 3, "").recall(&store, &package(), reason, None).unwrap(),
            Recall::Reset
        ));
        assert!(!store.enrolled(&package()), "a seal that can't be opened any more is forgotten");
        assert_eq!(
            fake_helper(tmp.path(), 0, "").recall(&store, &package(), reason, None).unwrap_err().code,
            ErrorCode::InvalidSelection,
            "no seal"
        );
    }

    /// A password changed from the CLI, by recovery or on another device changes the key
    /// file. Its seal is forgotten before Touch ID is asked, so the old password is never
    /// tried and never counts as a wrong one.
    #[test]
    fn a_seal_of_an_old_password_is_forgotten_without_a_prompt() {
        let (tmp, store) = store();
        let helper = fake_helper(tmp.path(), 0, r#"{"secret":"old password"}"#);
        helper.remember(&store, &package(), &secret("old password"), Some("before".into())).unwrap();
        assert!(store.current(&package(), Some("before")));
        assert!(store.current(&package(), None), "a key file that can't be read now proves nothing");
        assert!(matches!(helper.recall(&store, &package(), "unlock", Some("after")).unwrap(), Recall::Changed));
        assert!(!tmp.path().join("open.in").exists(), "the helper wasn't asked");
        assert!(!store.enrolled(&package()));
        helper.remember(&store, &package(), &secret("x"), Some("before".into())).unwrap();
        assert!(!store.current(&package(), Some("after")));
        assert!(!store.enrolled(&package()), "the dialog doesn't offer a seal of an old password");
        // A seal without a digest, or from before digests were kept, ends when its password
        // is refused.
        helper.remember(&store, &package(), &secret("x"), None).unwrap();
        assert!(store.current(&package(), Some("after")));
        std::fs::write(store.file(&package()), SEALED).unwrap();
        assert!(store.current(&package(), Some("after")));
        assert!(matches!(helper.recall(&store, &package(), "unlock", Some("after")).unwrap(), Recall::Password(_)));
        let sent: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("open.in")).unwrap()).unwrap();
        assert_eq!(sent["sealed"], serde_json::from_str::<serde_json::Value>(SEALED).unwrap());
        // Once its password opened the item, such a seal gets that key file's digest, and
        // from then on a password change ends it too.
        store.add_key_file(&package(), None).unwrap();
        assert!(store.current(&package(), Some("after")), "nothing to add");
        store.add_key_file(&package(), Some("after".into())).unwrap();
        store.add_key_file(&package(), Some("other".into())).unwrap();
        assert!(store.current(&package(), Some("after")), "a digest is never replaced");
        let kept = Kept::parse(&std::fs::read(store.file(&package())).unwrap()).unwrap();
        assert_eq!(kept.sealed, serde_json::from_str::<serde_json::Value>(SEALED).unwrap());
        assert!(!store.current(&package(), Some("changed again")));
        store.add_key_file(&package(), Some("after".into())).unwrap();
        assert!(!store.enrolled(&package()), "no seal, nothing written");
    }

    #[test]
    fn the_key_file_digest_follows_the_key_file_and_reads_only_a_plain_file() {
        let tmp = tempfile::tempdir().unwrap();
        let launcher = tmp.path().join("Finance.lwfolder");
        let vault = PackageLayout::new(tmp.path(), package()).vault_dir;
        assert_eq!(key_file_digest(&launcher, &package()), None, "no key file");
        std::fs::create_dir_all(&vault).unwrap();
        let key_file = vault.join(MASTERKEY_FILE);
        std::fs::write(&key_file, b"wrapped with the first password").unwrap();
        let first = key_file_digest(&launcher, &package()).unwrap();
        assert_eq!(first, hex::encode(Sha256::digest(b"wrapped with the first password")));
        std::fs::write(&key_file, b"wrapped with the second password").unwrap();
        assert_ne!(key_file_digest(&launcher, &package()).unwrap(), first);
        assert_eq!(key_file_digest(&launcher, &PackageId::new_random()), None, "another package");
        assert_eq!(key_file_digest(Path::new("Finance.lwfolder"), &package()), None, "no folder");
        // A link, a FIFO and a huge file are never read.
        std::fs::remove_file(&key_file).unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, b"x").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &key_file).unwrap();
        assert_eq!(key_file_digest(&launcher, &package()), None, "a link");
        std::fs::remove_file(&key_file).unwrap();
        assert!(Command::new("/usr/bin/mkfifo").arg(&key_file).status().unwrap().success());
        assert_eq!(key_file_digest(&launcher, &package()), None, "a FIFO, without waiting for a writer");
        std::fs::remove_file(&key_file).unwrap();
        std::fs::write(&key_file, vec![b'x'; MAX_KEY_FILE as usize + 1]).unwrap();
        assert_eq!(key_file_digest(&launcher, &package()), None, "too big");
    }

    /// A package deleted from the CLI or by recovery leaves the controller's list of known
    /// items: its seal goes with it.
    #[test]
    fn seals_of_packages_that_are_gone_are_forgotten() {
        let (tmp, store) = store();
        assert_eq!(store.forget_except(&HashSet::new()).unwrap(), 0, "no seals yet");
        let helper = fake_helper(tmp.path(), 0, SEALED);
        let other = PackageId::new_random();
        for package in [package(), other] {
            helper.remember(&store, &package, &secret("x"), None).unwrap();
        }
        std::fs::write(store.dir.join("not-a-seal.txt"), b"x").unwrap();
        assert_eq!(store.forget_except(&HashSet::from([package()])).unwrap(), 1);
        assert!(store.enrolled(&package()) && !store.enrolled(&other));
        assert!(store.dir.join("not-a-seal.txt").exists(), "only seals are touched");
        assert_eq!(store.forget_except(&HashSet::new()).unwrap(), 1);
        assert!(!store.enrolled(&package()));
    }

    #[test]
    fn a_damaged_seal_is_forgotten_and_forgetting_everything_is_safe() {
        let (tmp, store) = store();
        let helper = fake_helper(tmp.path(), 0, SEALED);
        helper.remember(&store, &package(), &secret("x"), None).unwrap();
        for damaged in ["not json", "[1]", r#"{"sealed":{},"extra":1}"#] {
            std::fs::write(store.file(&package()), damaged).unwrap();
            assert!(store.current(&package(), Some("aa")), "{damaged}: forgotten when it's used");
            assert!(matches!(helper.recall(&store, &package(), "unlock", None).unwrap(), Recall::Reset), "{damaged}");
            assert!(!store.enrolled(&package()));
        }
        store.forget(&package()).unwrap();
        helper.remember(&store, &package(), &secret("x"), None).unwrap();
        store.forget_all().unwrap();
        assert!(!store.any() && !store.dir.exists());
        store.forget_all().unwrap();
    }

    #[test]
    fn the_status_says_whether_touch_id_can_be_used() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(fake_helper(tmp.path(), 0, r#"{"available":true}"#).available());
        assert!(!fake_helper(tmp.path(), 0, r#"{"available":false}"#).available());
        assert!(!fake_helper(tmp.path(), 1, "").available());
        assert!(!Helper::at(&tmp.path().join("missing")).available());
    }

    /// Passwords with every kind of character the JSON must escape.
    const PASSWORDS: [&str; 6] = [
        "synthetic password",
        "quote \" backslash \\ slash /",
        "tab\tnewline\nreturn\r bell\u{7} nul\u{0} del\u{7f}",
        "accents \u{e9}e\u{301} and \u{1f512} and \u{2028}",
        "\\u0041 is not an escape here",
        "x",
    ];

    /// The request is exact JSON, built in 1 buffer that never grew.
    #[test]
    fn the_seal_request_is_json_written_in_place() {
        #[derive(Deserialize)]
        struct Request {
            aad: String,
            secret: String,
        }
        for password in PASSWORDS {
            let request = seal_request(&aad(&package()), &secret(password));
            assert_eq!(request.len(), request.capacity(), "{password:?}");
            let parsed: Request = serde_json::from_slice(&request).unwrap();
            assert_eq!((parsed.aad.as_str(), parsed.secret.as_str()), (aad(&package()).as_str(), password));
        }
    }

    /// The answer is read the way Swift's `JSONEncoder` writes it, and anything else is
    /// refused.
    #[test]
    fn the_password_is_read_from_the_answer_in_place() {
        for password in PASSWORDS {
            let answer = serde_json::to_vec(&serde_json::json!({ "secret": password })).unwrap();
            assert_eq!(opened_secret(&answer).unwrap().expose_str(), password, "{password:?}");
            // `JSONEncoder` escapes `/`, and may write any character as `\uXXXX`.
            let swift: String = password
                .chars()
                .map(|c| match c {
                    '/' => "\\/".to_owned(),
                    '"' => "\\\"".to_owned(),
                    '\\' => "\\\\".to_owned(),
                    c if c.is_control() || !c.is_ascii() => {
                        c.encode_utf16(&mut [0; 2]).iter().map(|unit| format!("\\u{unit:04X}")).collect()
                    }
                    c => c.to_string(),
                })
                .collect();
            let answer = format!(" {{ \"secret\" :\n\"{swift}\" }}\n");
            assert_eq!(opened_secret(answer.as_bytes()).unwrap().expose_str(), password, "{answer}");
        }
        for unreadable in [
            "",
            "{}",
            r#"{"secret":"x""#,
            r#"{"secret":"x"} x"#,
            r#"{"secret":"x","other":1}"#,
            r#"{"other":"x"}"#,
            r#"{"secret":1}"#,
            r#"{"secret":"\x"}"#,
            r#"{"secret":"\u12"}"#,
            r#"{"secret":"\ud83d"}"#,
            r#"{"secret":"\ud83dA"}"#,
            r#"{"secret":"\ude00"}"#,
            "{\"secret\":\"line\nbreak\"}",
        ] {
            assert!(opened_secret(unreadable.as_bytes()).is_err(), "{unreadable:?}");
        }
        assert!(opened_secret(b"{\"secret\":\"\xff\"}").is_err(), "not UTF-8");
    }

    /// A helper that says too much is stopped, and its answer isn't used.
    #[test]
    fn an_answer_longer_than_the_buffer_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().join("chatty");
        write_program(&program, "#!/bin/sh\ncat > /dev/null\nhead -c 70000 /dev/zero\n");
        assert!(Helper::at(&program).run("open", b"{}").is_err());
        let (code, output) = fake_helper(tmp.path(), 0, "short").run("open", b"{}").unwrap();
        assert_eq!((code, output.as_slice()), (0, b"short".as_slice()));
    }
}
