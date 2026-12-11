//! Password reminders.
//!
//! A reminder is a short text the user picks when they lock an item, to help them remember
//! its password. It's kept with the item, next to its vault and key file in the package
//! folder (`<package>/reminder.json`), so every device that opens the item can show it. It
//! has to be readable before the password is typed, so it isn't encrypted: anyone who can
//! see the item's folder can read it. The dialogs say so, and a reminder that holds the
//! password is refused. During a password change, so is one that holds the current
//! password, which still opens older backups and snapshots of the item.
//!
//! Lockwell only changes a reminder for someone who knows the password, but anyone who can
//! write to the item's folder can replace the file. So it's checked again each time it's
//! read, with the same character rules as the device labels other devices show: no control
//! characters, and no invisible or bidirectional formatting characters that could make it
//! look like something else. It's a hint, never proof of anything.
//!
//! The unlock dialogs only show it when the user asks. Nothing in Lockwell depends on it: a
//! missing, damaged, oversized or invalid file just means no reminder.

use std::path::{Path, PathBuf};

use lockwell_coordinator::is_disallowed_display_char;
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
/// [`REMINDER_MAX_CHARS`], has control characters or invisible formatting characters
/// ([`is_disallowed_display_char`]), or holds the password (compared without case, after
/// Unicode normalisation).
pub fn check_reminder(reminder: Option<&str>, password: &Secret) -> LwResult<Option<String>> {
    check_reminder_text(reminder, &[(password, HOLDS_PASSWORD)])
}

/// [`check_reminder`] for the reminder of a password change: it must hold neither the new
/// password nor the current one. The current password still opens older backups and
/// snapshots of the item, so a reminder that gives it away isn't harmless either.
pub fn check_reminder_for_change(reminder: Option<&str>, new: &Secret, current: &Secret) -> LwResult<Option<String>> {
    check_reminder_text(reminder, &[(new, HOLDS_PASSWORD), (current, HOLDS_CURRENT_PASSWORD)])
}

const HOLDS_PASSWORD: &str =
    "the password reminder holds the password. Anyone who can see the item can read the reminder";
const HOLDS_CURRENT_PASSWORD: &str = "the password reminder holds the current password. It still opens older backups of \
     the item, and anyone who can see the item can read the reminder";

fn check_reminder_text(reminder: Option<&str>, passwords: &[(&Secret, &str)]) -> LwResult<Option<String>> {
    let Some(text) = reminder.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let invalid = |why: &str| LwError::new(ErrorCode::InvalidSelection, why.to_string());
    if text.chars().count() > REMINDER_MAX_CHARS {
        return Err(invalid(&format!("the password reminder can have at most {REMINDER_MAX_CHARS} characters")));
    }
    if text.chars().any(is_disallowed_display_char) {
        return Err(invalid(
            "the password reminder can't have line breaks, other control characters or invisible formatting \
             characters",
        ));
    }
    if let Some((_, why)) = passwords.iter().find(|(password, _)| holds_password(text, password)) {
        return Err(invalid(why));
    }
    Ok(Some(text.to_string()))
}

/// True when `text` holds `password`, both compared in Unicode NFC and lowercase, the
/// password without whitespace at its ends. The password is folded 1 character at a time,
/// again for each place in `text` it's compared with, and never collected anywhere, so no
/// normalised copy of it is left in memory (the normaliser keeps a few combining marks in a
/// small buffer, as [`Secret::same_after_nfc`] does). `text` isn't secret.
fn holds_password(text: &str, password: &Secret) -> bool {
    let folded = || password.expose_str().nfc().flat_map(char::to_lowercase).skip_while(|c| c.is_whitespace());
    // Up to and including the last character that isn't whitespace.
    let len = folded().enumerate().filter(|(_, c)| !c.is_whitespace()).last().map_or(0, |(i, _)| i + 1);
    if len == 0 {
        return false;
    }
    let text: Vec<char> = text.nfc().flat_map(char::to_lowercase).collect();
    text.windows(len).any(|window| folded().take(len).eq(window.iter().copied()))
}

/// True for a reminder as Lockwell writes it: 1 to [`REMINDER_MAX_CHARS`] characters, no
/// whitespace at the ends, no control or invisible formatting characters.
fn is_valid_reminder(text: &str) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.chars().count() <= REMINDER_MAX_CHARS
        && !text.chars().any(is_disallowed_display_char)
}

/// The reminder kept in `package_dir`, or `None`. Best effort: a file that is missing,
/// unreadable, too large, a link or not a valid reminder counts as no reminder. The file
/// may have been replaced by anyone who can write to the share, so the text is checked with
/// the rules Lockwell writes it with.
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
    let valid = file.schema_version == REMINDER_SCHEMA_VERSION && is_valid_reminder(&file.reminder);
    if !valid {
        tracing::info!("a password reminder isn't valid, so it's not shown");
    }
    valid.then_some(file.reminder)
}

/// A reminder recorded in the local journal for a password change that recovery finishes
/// ([`crate::journal::JournalRecord::new_reminder`]), if it's still one Lockwell would write.
pub(crate) fn journaled_reminder(text: Option<&str>) -> LwResult<Option<&str>> {
    match text {
        Some(text) if !is_valid_reminder(text) => {
            Err(LwError::new(ErrorCode::RecoveryRequired, "the journal records an invalid password reminder"))
        }
        other => Ok(other),
    }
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
/// (`AUTH_FAILED_OR_KEY_METADATA_INVALID` otherwise), so Lockwell only does this for someone
/// who knows it, and the reminder is checked against it. That doesn't protect the file:
/// anyone who can write to the share can replace it, which is why [`read_reminder`] checks
/// it again. Refused while an operation on the item is unfinished (`RECOVERY_REQUIRED`).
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
        // Text that could look like something else on another device, as in device labels.
        assert_eq!(code("my pet\u{202E}god"), ErrorCode::InvalidSelection, "a bidirectional override");
        assert_eq!(code("zero\u{200B}width"), ErrorCode::InvalidSelection);
        assert_eq!(code("\u{FEFF}byte order mark"), ErrorCode::InvalidSelection);
        assert_eq!(code("isolate \u{2066}x\u{2069}"), ErrorCode::InvalidSelection);
        // Every other format character, tag characters and the Hangul fillers too.
        for c in ['\u{061C}', '\u{206A}', '\u{206F}', '\u{00AD}', '\u{E0041}', '\u{3164}', '\u{FFA0}'] {
            assert_eq!(code(&format!("pet{c}name")), ErrorCode::InvalidSelection, "U+{:04X}", u32::from(c));
            assert!(!is_valid_reminder(&format!("pet{c}name")), "U+{:04X} on the share", u32::from(c));
        }
        // Compared after NFC and without case, ignoring spaces around the password.
        let accented = pw(" Caf\u{e9} au lait 1999 ");
        assert!(check_reminder(Some("drink: CAFE\u{301} AU LAIT 1999"), &accented).is_err());
        assert!(check_reminder(Some("drink: cafe au lait 1999"), &accented).is_ok());
        // A password of spaces only can't be found in anything.
        assert!(check_reminder(Some("anything"), &pw("   ")).is_ok());
    }

    #[test]
    fn a_password_change_refuses_a_reminder_that_holds_either_password() {
        let new = pw("the replacement password 2");
        let current = pw("the current password 1");
        let checked = |text: &str| check_reminder_for_change(Some(text), &new, &current);
        assert_eq!(checked(" my second pet ").unwrap().as_deref(), Some("my second pet"));
        let error = checked("was: The Current Password 1").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection);
        assert!(error.message.contains("current password"), "{error}");
        assert!(error.message.contains("older backups"), "{error}");
        let error = checked("is: the replacement password 2").unwrap_err();
        assert!(!error.message.contains("current password"), "{error}");
        assert_eq!(check_reminder_for_change(None, &new, &current).unwrap(), None);
    }

    #[test]
    fn a_reminder_on_the_share_is_checked_when_its_read() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path();
        let put = |text: &str| {
            let file = serde_json::json!({ "schemaVersion": 1, "reminder": text });
            std::fs::write(reminder_path(package), serde_json::to_vec(&file).unwrap()).unwrap();
            read_reminder(package)
        };
        assert_eq!(put("first pet").as_deref(), Some("first pet"));
        // Someone with write access to the share replaced it.
        assert_eq!(put("evil\u{202E}gnp.exe"), None, "a bidirectional override");
        assert_eq!(put("zero\u{200B}width"), None);
        assert_eq!(put("line\nbreak"), None);
        assert_eq!(put(" padded "), None, "Lockwell never writes one with spaces at its ends");
        assert_eq!(put(""), None);
        assert_eq!(put(&"x".repeat(REMINDER_MAX_CHARS + 1)), None);
        assert_eq!(put(&"x".repeat(REMINDER_MAX_CHARS)).map(|text| text.len()), Some(REMINDER_MAX_CHARS));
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
            // macOS temp folders sit under /var, a link Lockwell refuses above an item.
            #[cfg(unix)]
            let root = std::fs::canonicalize(tmp.path()).unwrap();
            #[cfg(not(unix))]
            let root = tmp.path().to_path_buf();
            let ctx = context(&root);
            let share = root.join("share");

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
            // The current password still opens older backups: a reminder can't give it away.
            let error = change(Some("it was synthetic reminder password"), OLD, NEW).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
            assert_eq!(item_reminder(&launcher).unwrap().as_deref(), Some("my first dog"), "nothing changed");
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
