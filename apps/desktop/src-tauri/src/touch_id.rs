//! Touch ID unlock on macOS: the optional convenience unlock of ADR-005 and plan section 4.2,
//! off unless the user turns it on in Settings and then chooses it for an item.
//!
//! An item's password is sealed with a Secure Enclave key that only works on this Mac, while
//! it's unlocked, after Touch ID with the fingerprints enrolled at the time
//! (`native/macos-touchid`). The sealed form is a file per item in `<data dir>/touch-id`,
//! private to the user. It's bound to the item's package ID, so it can't be used for another
//! item. Adding or removing a fingerprint ends every seal: the item then asks for its password
//! again. Nothing here holds a password longer than 1 request, and passwords travel to the
//! helper only on its stdin and stdout.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use lockwell_core::{ErrorCode, LwError, LwResult, PackageId, Secret};
use lockwell_platform::{AppDirs, ensure_private_dir};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The helper program next to the desktop app.
const HELPER: &str = "lockwell-touchid";
/// Folder of the sealed passwords, in the data folder.
const STORE_DIR: &str = "touch-id";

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
    /// Touch ID isn't available right now (no fingerprint, too many tries).
    Unavailable,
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
    fn write(&self, package: &PackageId, sealed: &[u8]) -> LwResult<()> {
        ensure_private_dir(&self.dir)?;
        let target = self.file(package);
        let temp = self.dir.join(format!(".{}.tmp-{}", package.to_canonical(), std::process::id()));
        let fail = |e: std::io::Error| LwError::from_io(ErrorCode::PermissionDenied, "saving the Touch ID seal", &e);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&temp).and_then(|mut file| {
            file.write_all(sealed)?;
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
struct SealInput<'a> {
    aad: &'a str,
    secret: &'a str,
}

#[derive(Serialize)]
struct OpenInput<'a> {
    aad: &'a str,
    reason: &'a str,
    sealed: serde_json::Value,
}

#[derive(Deserialize)]
struct Opened {
    secret: String,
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

    /// Seals `password` for `package` and keeps it in `store`. No Touch ID prompt.
    pub fn remember(&self, store: &Store, package: &PackageId, password: &Secret) -> LwResult<()> {
        let aad = aad(package);
        let input = Zeroizing::new(
            serde_json::to_vec(&SealInput { aad: &aad, secret: password.expose_str() })
                .map_err(|_| LwError::internal("couldn't prepare the Touch ID seal"))?,
        );
        match self.run("seal", &input)? {
            (0, sealed) => store.write(package, &sealed),
            (4, _) => Err(LwError::new(ErrorCode::DependencyMissing, "Touch ID isn't available on this Mac")),
            _ => Err(LwError::internal("Touch ID couldn't seal the password")),
        }
    }

    /// Asks for Touch ID and opens the seal of `package`. `reason` finishes the system's
    /// sentence "Lockwell is trying to ...". A seal that can't be opened any more is forgotten.
    pub fn recall(&self, store: &Store, package: &PackageId, reason: &str) -> LwResult<Recall> {
        let Some(sealed) = store.read(package)? else {
            return Err(LwError::new(ErrorCode::InvalidSelection, "Touch ID isn't set up for this item"));
        };
        let Ok(sealed) = serde_json::from_slice::<serde_json::Value>(&sealed) else {
            store.forget(package)?;
            return Ok(Recall::Reset);
        };
        let aad = aad(package);
        let input = serde_json::to_vec(&OpenInput { aad: &aad, reason, sealed })
            .map_err(|_| LwError::internal("couldn't prepare the Touch ID request"))?;
        let (code, output) = self.run("open", &input)?;
        let output = Zeroizing::new(output);
        match code {
            0 => {
                let opened: Opened = serde_json::from_slice(&output)
                    .map_err(|_| LwError::internal("Touch ID gave an answer Lockwell can't read"))?;
                Ok(Recall::Password(Secret::from_string(opened.secret)))
            }
            2 => Ok(Recall::Cancelled),
            3 => {
                store.forget(package)?;
                Ok(Recall::Reset)
            }
            4 => Ok(Recall::Unavailable),
            _ => Err(LwError::internal("Touch ID couldn't open the sealed password")),
        }
    }

    /// Runs the helper with `input` on stdin. Its exit code and stdout.
    fn run(&self, command: &str, input: &[u8]) -> LwResult<(i32, Vec<u8>)> {
        let mut child = Command::new(&self.program)
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "starting the Touch ID helper", &e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input)
                .map_err(|e| LwError::from_io(ErrorCode::Internal, "talking to the Touch ID helper", &e))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "waiting for the Touch ID helper", &e))?;
        Ok((output.status.code().unwrap_or(1), output.stdout))
    }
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
        std::fs::write(&program, script).unwrap();
        let mut perms = std::fs::metadata(&program).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&program, perms).unwrap();
        Helper::at(&program)
    }

    fn package() -> PackageId {
        PackageId::parse("11111111-2222-4333-8444-555555555555").unwrap()
    }

    #[test]
    fn a_seal_is_private_and_bound_to_its_item() {
        let (tmp, store) = store();
        let sealed = r#"{"v":1,"key":"a2V5","ephemeral":"ZQ==","salt":"cw==","box":"Ym94"}"#;
        let helper = fake_helper(tmp.path(), 0, sealed);
        helper.remember(&store, &package(), &Secret::from_string("synthetic password".into())).unwrap();
        assert!(store.enrolled(&package()) && store.any());
        assert_eq!(std::fs::read_to_string(store.file(&package())).unwrap(), sealed);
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
    }

    #[test]
    fn opening_gives_the_password_or_says_why_not() {
        let (tmp, store) = store();
        fake_helper(tmp.path(), 0, r#"{"v":1}"#)
            .remember(&store, &package(), &Secret::from_string("x".into()))
            .unwrap();
        let reason = "unlock \"Finance\"";
        match fake_helper(tmp.path(), 0, r#"{"secret":"synthetic password"}"#)
            .recall(&store, &package(), reason)
            .unwrap()
        {
            Recall::Password(secret) => assert_eq!(secret.expose_str(), "synthetic password"),
            _ => panic!("expected the password"),
        }
        let sent: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("open.in")).unwrap()).unwrap();
        assert_eq!((sent["reason"].as_str(), sent["sealed"]["v"].as_i64()), (Some(reason), Some(1)));
        assert!(matches!(
            fake_helper(tmp.path(), 2, "").recall(&store, &package(), reason).unwrap(),
            Recall::Cancelled
        ));
        assert!(matches!(
            fake_helper(tmp.path(), 4, "").recall(&store, &package(), reason).unwrap(),
            Recall::Unavailable
        ));
        assert!(store.enrolled(&package()), "cancelling or no Touch ID right now keeps the seal");
        assert!(fake_helper(tmp.path(), 1, "").recall(&store, &package(), reason).is_err());
        assert!(matches!(fake_helper(tmp.path(), 3, "").recall(&store, &package(), reason).unwrap(), Recall::Reset));
        assert!(!store.enrolled(&package()), "a seal that can't be opened any more is forgotten");
        assert_eq!(
            fake_helper(tmp.path(), 0, "").recall(&store, &package(), reason).unwrap_err().code,
            ErrorCode::InvalidSelection,
            "no seal"
        );
    }

    #[test]
    fn a_damaged_seal_is_forgotten_and_forgetting_everything_is_safe() {
        let (tmp, store) = store();
        let helper = fake_helper(tmp.path(), 0, "not json");
        helper.remember(&store, &package(), &Secret::from_string("x".into())).unwrap();
        assert!(matches!(helper.recall(&store, &package(), "unlock").unwrap(), Recall::Reset));
        assert!(!store.enrolled(&package()));
        store.forget(&package()).unwrap();
        helper.remember(&store, &package(), &Secret::from_string("x".into())).unwrap();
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
}
