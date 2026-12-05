//! Password reminders.
//!
//! A reminder is a short text the user picks when they lock an item, to help them remember
//! its password. It's kept with the item, next to its vault and key file in the package
//! folder (`<package>/reminder.json`), so every device that opens the item can show it. It
//! has to be readable before the password is typed, so it isn't encrypted: anyone who can
//! see the item's folder can read it. The dialogs say so, and a reminder that holds the
//! password is refused.
//!
//! The unlock dialogs only show it when the user asks. Nothing in Lockwell depends on it: a
//! missing, damaged or oversized file just means no reminder.

use std::path::{Path, PathBuf};

use lockwell_core::layout::REMINDER_FILE;
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId, Secret};
use lockwell_storage::fsx;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::selection::write_error;
use crate::session::{require_no_transaction, resolve_item};

/// Longest reminder, in characters.
pub const REMINDER_MAX_CHARS: usize = 200;
/// Largest `reminder.json` read, in bytes. A 200 character reminder fits many times over.
const REMINDER_FILE_MAX_BYTES: usize = 4 * 1024;
const REMINDER_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReminderFile {
    schema_version: u32,
    reminder: String,
}

/// The reminder file of the package in `package_dir`.
pub fn reminder_path(package_dir: &Path) -> PathBuf {
    package_dir.join(REMINDER_FILE)
}

/// Check a reminder the user typed for `password` and return it as it's kept: trimmed. An
/// empty reminder is `None`. `INVALID_SELECTION` when it's longer than
/// [`REMINDER_MAX_CHARS`], has control characters, or holds the password (compared without
/// case, after Unicode normalisation).
pub fn check_reminder(reminder: Option<&str>, password: &Secret) -> LwResult<Option<String>> {
    let Some(text) = reminder.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let invalid = |why: &str| LwError::new(ErrorCode::InvalidSelection, why.to_string());
    if text.chars().count() > REMINDER_MAX_CHARS {
        return Err(invalid(&format!("the password reminder can have at most {REMINDER_MAX_CHARS} characters")));
    }
    if text.chars().any(char::is_control) {
        return Err(invalid("the password reminder can't have line breaks or other control characters"));
    }
    let fold = |s: &str| s.nfc().flat_map(char::to_lowercase).collect::<String>();
    let password = zeroize::Zeroizing::new(fold(password.expose_str()));
    if !password.trim().is_empty() && fold(text).contains(password.trim()) {
        return Err(invalid(
            "the password reminder holds the password. Anyone who can see the item can read the reminder",
        ));
    }
    Ok(Some(text.to_string()))
}

/// The reminder kept in `package_dir`, or `None`. Best effort: a file that is missing,
/// unreadable, too large, a link or not a valid reminder counts as no reminder.
pub fn read_reminder(package_dir: &Path) -> Option<String> {
    let path = reminder_path(package_dir);
    let bytes = match fsx::read_file_bounded(&path, REMINDER_FILE_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::info!(error = ?error.kind(), "a password reminder can't be read");
            return None;
        }
    };
    let file: ReminderFile = serde_json::from_slice(&bytes).ok()?;
    let valid = file.schema_version == REMINDER_SCHEMA_VERSION
        && !file.reminder.trim().is_empty()
        && file.reminder.chars().count() <= REMINDER_MAX_CHARS
        && !file.reminder.chars().any(char::is_control);
    valid.then_some(file.reminder)
}

/// Keep `reminder` in `package_dir` (an atomic durable replace), or remove the reminder when
/// it's `None`. `reminder` must have passed [`check_reminder`].
pub fn write_reminder(package_dir: &Path, reminder: Option<&str>, op: OperationId) -> LwResult<()> {
    let path = reminder_path(package_dir);
    match reminder {
        Some(text) => {
            let file = ReminderFile { schema_version: REMINDER_SCHEMA_VERSION, reminder: text.to_string() };
            let bytes = serde_json::to_vec_pretty(&file)
                .map_err(|_| LwError::internal("the password reminder couldn't be encoded"))?;
            fsx::replace_file_durable(&path, &bytes, op)
                .map_err(|error| write_error(ErrorCode::PermissionDenied, "saving the password reminder", &error))
        }
        None => match fsx::remove_file_nofollow(&path) {
            Ok(()) => fsx::sync_dir(package_dir)
                .map_err(|error| write_error(ErrorCode::PermissionDenied, "removing the password reminder", &error)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(write_error(ErrorCode::PermissionDenied, "removing the password reminder", &error)),
        },
    }
}

/// The reminder of the item whose launcher is `launcher`, for the unlock dialogs. `None`
/// when it has none.
pub fn item_reminder(launcher: &Path) -> LwResult<Option<String>> {
    let item = resolve_item(launcher)?;
    Ok(read_reminder(&item.layout.package_dir))
}

/// Set, change or remove the reminder of an existing item. The password must open the item
/// (`AUTH_FAILED_OR_KEY_METADATA_INVALID` otherwise), so only someone who knows it can
/// change what other devices show, and the reminder is checked against it. Refused while an
/// operation on the item is unfinished (`RECOVERY_REQUIRED`).
pub fn set_reminder(
    ctx: &crate::OpContext,
    launcher: &Path,
    password: &Secret,
    reminder: Option<&str>,
) -> LwResult<Option<String>> {
    let reminder = check_reminder(reminder, password)?;
    let item = resolve_item(launcher)?;
    require_no_transaction(&item)?;
    let mut engine = ctx.engines.spawn()?;
    let handle = crate::protect::authenticate(
        engine.as_mut(),
        &item.layout.vault_dir,
        password,
        item.descriptor.engine_vault_id,
    )?;
    let closed = engine.close(handle);
    let stopped = engine.shutdown();
    closed?;
    stopped?;
    write_reminder(&item.layout.package_dir, reminder.as_deref(), OperationId::new_random())?;
    Ok(reminder)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(text: &str) -> Secret {
        Secret::from_string(text.to_string())
    }

    #[test]
    fn reminders_are_trimmed_and_checked() {
        let password = pw("Correct Horse 1999");
        assert_eq!(check_reminder(None, &password).unwrap(), None);
        assert_eq!(check_reminder(Some("   "), &password).unwrap(), None);
        assert_eq!(check_reminder(Some("  the horse year "), &password).unwrap().as_deref(), Some("the horse year"));
        let code = |text: &str| check_reminder(Some(text), &password).unwrap_err().code;
        assert_eq!(code("it is correct horse 1999!"), ErrorCode::InvalidSelection, "holds the password");
        assert_eq!(code("line\nbreak"), ErrorCode::InvalidSelection);
        assert_eq!(code(&"x".repeat(REMINDER_MAX_CHARS + 1)), ErrorCode::InvalidSelection);
        assert!(check_reminder(Some(&"x".repeat(REMINDER_MAX_CHARS)), &password).is_ok());
    }

    mod workflows {
        use std::sync::Arc;

        use lockwell_core::{CancelToken, NoProgress};
        use lockwell_engine_api::{MockEngine, VaultEngine};

        use super::*;
        use crate::context::{EngineFactory, FakePlatform, NoFaults, OpContext};
        use crate::journal::Journal;
        use crate::protect::{OriginalPolicy, ProtectRequest, protect_folder};
        use crate::rewrap::{ChangePasswordRequest, change_password};

        struct MockFactory;

        impl EngineFactory for MockFactory {
            fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
                Ok(Box::new(MockEngine::new()))
            }
        }

        const OLD: &str = "synthetic reminder password";
        const NEW: &str = "another synthetic password";

        fn context(root: &Path) -> OpContext {
            OpContext {
                engines: Arc::new(MockFactory),
                journal: Journal::open(&root.join("app").join("journal")).unwrap(),
                platform: Arc::new(FakePlatform::new(&root.join("app").join("mounts"))),
                faults: Arc::new(NoFaults),
                scan_policy: Default::default(),
                device_label: None,
            }
        }

        fn protect(ctx: &OpContext, source: &Path, reminder: Option<&str>) -> LwResult<PathBuf> {
            std::fs::create_dir_all(source).unwrap();
            std::fs::write(source.join("a.txt"), b"synthetic").unwrap();
            protect_folder(
                ctx,
                ProtectRequest {
                    source: source.to_path_buf(),
                    password: pw(OLD),
                    confirmation: pw(OLD),
                    original: OriginalPolicy::Delete,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: reminder.map(str::to_string),
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .map(|outcome| outcome.launcher)
        }

        #[test]
        fn a_reminder_is_kept_with_the_item_and_follows_the_password() {
            let tmp = tempfile::tempdir().unwrap();
            let ctx = context(tmp.path());
            let share = tmp.path().join("share");

            // A reminder that holds the password is refused before anything happens.
            let error = protect(&ctx, &share.join("Refused"), Some("it is synthetic reminder password")).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
            assert!(share.join("Refused").join("a.txt").is_file(), "the original is untouched");

            let launcher = protect(&ctx, &share.join("Kept"), Some(" my first pet ")).unwrap();
            assert_eq!(item_reminder(&launcher).unwrap().as_deref(), Some("my first pet"));
            let package = resolve_item(&launcher).unwrap().layout.package_dir;
            assert!(reminder_path(&package).is_file(), "next to the vault in the package");

            // Changing it needs the item's password.
            let wrong = set_reminder(&ctx, &launcher, &pw("not the password at all"), Some("x")).unwrap_err();
            assert_eq!(wrong.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "{wrong}");
            assert_eq!(
                set_reminder(&ctx, &launcher, &pw(OLD), Some("my first dog")).unwrap().as_deref(),
                Some("my first dog")
            );
            assert_eq!(item_reminder(&launcher).unwrap().as_deref(), Some("my first dog"));

            // A password change replaces it: the old one describes the old password.
            let change = |reminder: Option<&str>, old: &str, new: &str| {
                change_password(
                    &ctx,
                    ChangePasswordRequest {
                        launcher: launcher.clone(),
                        old: pw(old),
                        new: pw(new),
                        confirmation: pw(new),
                        reminder: reminder.map(str::to_string),
                    },
                    &mut NoProgress,
                    &CancelToken::new(),
                )
            };
            let changed = change(Some("the new one"), OLD, NEW).unwrap();
            assert_eq!(changed.notice, None);
            assert_eq!(item_reminder(&launcher).unwrap().as_deref(), Some("the new one"));
            change(None, NEW, OLD).unwrap();
            assert_eq!(item_reminder(&launcher).unwrap(), None, "no reminder for the new password removes the old");
            assert_eq!(set_reminder(&ctx, &launcher, &pw(OLD), None).unwrap(), None);
        }
    }

    #[test]
    fn reminders_are_kept_read_back_and_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path();
        assert_eq!(read_reminder(package), None);
        write_reminder(package, Some("first pet"), OperationId::new_random()).unwrap();
        assert_eq!(read_reminder(package).as_deref(), Some("first pet"));
        write_reminder(package, Some("street I grew up on"), OperationId::new_random()).unwrap();
        assert_eq!(read_reminder(package).as_deref(), Some("street I grew up on"));
        write_reminder(package, None, OperationId::new_random()).unwrap();
        assert_eq!(read_reminder(package), None);
        write_reminder(package, None, OperationId::new_random()).unwrap();

        // Damaged content is no reminder, never an error.
        std::fs::write(reminder_path(package), b"{ not json").unwrap();
        assert_eq!(read_reminder(package), None);
        std::fs::write(reminder_path(package), vec![b' '; 10_000]).unwrap();
        assert_eq!(read_reminder(package), None);
    }
}
