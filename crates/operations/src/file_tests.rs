//! Protecting single files with the mock engine (plan section 10, AC-21 to AC-24): preflight,
//! protect, unlock with the `content/` mount root, edits through the mount, lock, change
//! password and remove protection with the extra-files rule. The crash and failure matrix for
//! files is in `crash_matrix`, the real worker and mount tests in `protect` and `session`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lockwell_coordinator as coordination;
use lockwell_core::layout::RESERVED_DATA_DIR;
use lockwell_core::{AccessMode, CancelToken, ErrorCode, ItemKind, LwResult, NoProgress, Secret};
use lockwell_engine_api::{CloseReport, ITEM_METADATA_PATH, MockController, MockEngine, VaultEngine};

use crate::context::{EngineFactory, FakePlatform, Fault, FaultInjector, OpContext};
use crate::item_meta::FileItem;
use crate::journal::Journal;
use crate::protect::{OriginalDisposition, OriginalPolicy, ProtectFileRequest, ProtectOutcome, protect_file};
use crate::restore::{PackageDisposition, RemoveProtectionOutcome, RemoveProtectionRequest, remove_protection};
use crate::selection::preflight_file;
use crate::session::{LockResult, UnlockRequest, UnlockedSession, inspect_item, lock, reopen_item, unlock};

const PASSPORT: &[u8] = b"synthetic passport bytes";

struct SharedMock(MockController);

impl EngineFactory for SharedMock {
    fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
        Ok(Box::new(MockEngine::with_controller(self.0.clone())))
    }
}

fn password() -> Secret {
    Secret::from_string("test-only file password".into())
}

struct Fx {
    _tmp: tempfile::TempDir,
    share: PathBuf,
    ctx: OpContext,
    ctl: MockController,
    platform: Arc<FakePlatform>,
}

impl Fx {
    fn new() -> Self {
        Self::with_faults(Arc::new(crate::context::NoFaults))
    }

    fn with_faults(faults: Arc<dyn FaultInjector>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let share = root.join("share");
        fs::create_dir_all(&share).unwrap();
        let ctl = MockController::new();
        ctl.enable_fake_mount(true);
        let platform = Arc::new(FakePlatform::new(&root.join("app").join("mounts")));
        let ctx = OpContext {
            engines: Arc::new(SharedMock(ctl.clone())),
            journal: Journal::open(&root.join("app").join("journal")).unwrap(),
            platform: platform.clone(),
            faults,
            scan_policy: Default::default(),
            device_label: None,
        };
        Fx { _tmp: tmp, share, ctx, ctl, platform }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.share.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn protect_with(
        &self,
        source: &Path,
        stem: Option<&str>,
        original: OriginalPolicy,
        password: Secret,
    ) -> LwResult<ProtectOutcome> {
        protect_file(
            &self.ctx,
            ProtectFileRequest {
                source: source.to_path_buf(),
                confirmation: password.duplicate(),
                password,
                original,
                display_stem: stem.map(str::to_string),
                acknowledged_quiescence: true,
                reminder: None,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
    }

    fn protect(&self, source: &Path, stem: Option<&str>) -> ProtectOutcome {
        self.protect_with(source, stem, OriginalPolicy::Delete, password()).unwrap()
    }

    fn vault(&self, launcher: &Path) -> PathBuf {
        lockwell_descriptor::load(launcher).unwrap().layout.vault_dir
    }

    /// What a program does through the mount, played on the vault directly.
    fn edit(&self, launcher: &Path, change: impl FnOnce(&MockEngine, &lockwell_engine_api::VaultHandle)) {
        let mut engine = MockEngine::new();
        let handle = engine.authenticate(&self.vault(launcher), &password()).unwrap();
        change(&engine, &handle);
        engine.close(handle).unwrap();
    }

    fn unlock(&self, launcher: &Path, open: bool) -> LwResult<UnlockedSession> {
        unlock(
            &self.ctx,
            UnlockRequest {
                launcher: launcher.to_path_buf(),
                password: password(),
                mode: AccessMode::ReadWrite,
                open_file_manager: open,
            },
        )
    }

    fn restore(&self, launcher: &Path, destination: Option<&str>, delete: bool) -> LwResult<RemoveProtectionOutcome> {
        remove_protection(
            &self.ctx,
            RemoveProtectionRequest {
                launcher: launcher.to_path_buf(),
                password: password(),
                destination_name: destination.map(str::to_string),
                delete_package: delete,
                acknowledged_plaintext: true,
                skip_damaged: false,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(&self.share).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    fn idle(&self, launcher: &Path) {
        assert!(self.ctx.journal.list().unwrap().is_empty(), "journal empty");
        let status = inspect_item(&self.ctx, launcher).unwrap();
        assert!(status.claim.is_free(), "claim released");
        assert!(status.pending_operation.is_none(), "no marker");
    }
}

/// Every file name and every file's bytes under `root`, as text.
fn everything_under(root: &Path) -> String {
    let mut out = String::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            out.push_str(&entry.file_name().to_string_lossy());
            out.push('\n');
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                out.push_str(&String::from_utf8_lossy(&fs::read(entry.path()).unwrap()));
                out.push('\n');
            }
        }
    }
    out
}

#[test]
fn preflight_file_describes_the_file_and_refuses_what_it_cant_protect() {
    let fx = Fx::new();
    let source = fx.file("Passport.pdf", PASSPORT);
    let report = preflight_file(&fx.ctx, &source).unwrap();
    assert_eq!(report.kind, ItemKind::File);
    assert_eq!(report.name, "Passport.pdf");
    assert_eq!(report.parent, fx.share);
    assert_eq!((report.inventory.files, report.inventory.dirs, report.inventory.bytes), (1, 0, PASSPORT.len() as u64));
    assert!(report.required_bytes > 0 && report.warnings.is_empty());

    let code = |path: &Path| preflight_file(&fx.ctx, path).unwrap_err().code;
    fs::create_dir(fx.share.join("A folder")).unwrap();
    assert_eq!(code(&fx.share.join("A folder")), ErrorCode::InvalidSelection);
    assert_eq!(code(&fx.share.join("missing.pdf")), ErrorCode::InvalidSelection);
    assert_eq!(code(&fx.file("Item.lwfile", b"{}")), ErrorCode::InvalidSelection, "a launcher");
    assert_eq!(code(&fx.file("Item.LWFOLDER", b"{}")), ErrorCode::InvalidSelection, "a launcher");
    assert_eq!(code(&fx.file("x.lockwell-retired-1", b"r")), ErrorCode::InvalidSelection, "reserved");
    fs::create_dir_all(fx.share.join(RESERVED_DATA_DIR)).unwrap();
    let inside = fx.share.join(RESERVED_DATA_DIR).join("inside.txt");
    fs::write(&inside, b"x").unwrap();
    assert_eq!(code(&inside), ErrorCode::InvalidSelection, "inside the data root");
    assert_eq!(code(Path::new("relative.pdf")), ErrorCode::InvalidSelection);
    // The launcher name must be free.
    fx.file("Taken.txt.lwfile", b"not ours");
    assert_eq!(code(&fx.file("Taken.txt", b"t")), ErrorCode::DestinationExists);
    // A second name for the same bytes would keep plaintext out of reach of the cleanup.
    let linked = fx.file("Linked.txt", b"l");
    fs::hard_link(&linked, fx.share.join("Other name.txt")).unwrap();
    assert_eq!(code(&linked), ErrorCode::PathUnsafe, "hard link");
    // Refused by the platform (drive roots, system folders, Lockwell's own folders).
    fx.platform.refused.lock().unwrap().push(source.clone());
    assert_eq!(code(&source), ErrorCode::InvalidSelection);
}

#[cfg(windows)]
#[test]
fn preflight_file_accepts_the_mark_of_the_web_and_refuses_other_streams_and_junctions() {
    let fx = Fx::new();
    let download = fx.file("download.pdf", b"pdf");
    fs::write(fx.share.join("download.pdf:Zone.Identifier"), b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    let report = preflight_file(&fx.ctx, &download).unwrap();
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    fs::write(fx.share.join("download.pdf:hidden"), b"data in a stream").unwrap();
    assert_eq!(preflight_file(&fx.ctx, &download).unwrap_err().code, ErrorCode::PathUnsafe);

    let outside = fx.share.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("inner.txt"), b"x").unwrap();
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(fx.share.join("via"))
        .arg(&outside)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        preflight_file(&fx.ctx, &fx.share.join("via").join("inner.txt")).unwrap_err().code,
        ErrorCode::PathUnsafe
    );
}

#[test]
fn protecting_a_file_keeps_its_name_inside_the_vault_only() {
    let fx = Fx::new();
    let source = fx.file("Passport.pdf", PASSPORT);
    let outcome = fx.protect(&source, Some("Document"));
    assert_eq!(outcome.launcher, fx.share.join("Document.lwfile"));
    assert_eq!((outcome.files, outcome.dirs, outcome.bytes), (1, 0, PASSPORT.len() as u64));
    assert_eq!(outcome.original, OriginalDisposition::Deleted);
    assert!(!source.exists());
    assert_eq!(fx.names(), [RESERVED_DATA_DIR, "Document.lwfile"]);
    let item = lockwell_descriptor::load(&outcome.launcher).unwrap();
    assert_eq!(item.descriptor.kind, ItemKind::File);
    assert_eq!(item.descriptor.engine_vault_id, outcome.engine_vault_id);
    let vault = fx.vault(&outcome.launcher);
    assert_eq!(MockEngine::stored_file(&vault, "content/Passport.pdf").unwrap(), PASSPORT);
    let metadata = MockEngine::stored_file(&vault, ITEM_METADATA_PATH).unwrap();
    let parsed = FileItem::parse(std::str::from_utf8(&metadata).unwrap()).unwrap();
    assert_eq!(parsed.primary_name, "Passport.pdf");
    // The name is nowhere on the share: not in the launcher, the marker, the claim or a name.
    let on_share = everything_under(&fx.share);
    assert!(!on_share.contains("Passport"), "{on_share}");
    fx.idle(&outcome.launcher);
}

#[test]
fn extensionless_names_with_spaces_and_the_keep_policy() {
    let fx = Fx::new();
    let source = fx.file("Tax return 2024", b"synthetic return");
    let outcome = fx.protect_with(&source, None, OriginalPolicy::Keep, password()).unwrap();
    assert_eq!(outcome.launcher, fx.share.join("Tax return 2024.lwfile"));
    let OriginalDisposition::Retained { path, changed: None } = &outcome.original else { panic!("kept") };
    assert!(path.file_name().unwrap().to_str().unwrap().starts_with("Tax return 2024.lockwell-retired-"));
    assert_eq!(fs::read(path).unwrap(), b"synthetic return");
    assert!(!source.exists());
    assert_eq!(
        MockEngine::stored_file(&fx.vault(&outcome.launcher), "content/Tax return 2024").unwrap(),
        b"synthetic return"
    );
    fx.idle(&outcome.launcher);
}

#[test]
fn a_bad_copy_or_a_changed_source_is_refused_and_the_file_kept() {
    let fx = Fx::new();
    let source = fx.file("Passport.pdf", PASSPORT);
    fx.ctl.corrupt_next_import_file("content/Passport.pdf");
    let error = fx.protect_with(&source, None, OriginalPolicy::Delete, password()).unwrap_err();
    assert_eq!(error.code, ErrorCode::VerificationFailed, "{error}");
    assert_eq!(fs::read(&source).unwrap(), PASSPORT);
    assert_eq!(fx.names(), [RESERVED_DATA_DIR, "Passport.pdf"]);
    assert!(fx.ctx.journal.list().unwrap().is_empty());

    /// A program saves the file while it's being protected.
    struct WriteDuringCopy(std::sync::Mutex<Option<PathBuf>>);
    impl FaultInjector for WriteDuringCopy {
        fn at(&self, point: &str) -> Option<Fault> {
            if point == "protect:after-copying"
                && let Some(path) = self.0.lock().unwrap().as_ref()
            {
                fs::write(path, b"saved while protecting").unwrap();
            }
            None
        }
    }
    let writer = Arc::new(WriteDuringCopy(std::sync::Mutex::new(None)));
    let fx = Fx::with_faults(writer.clone());
    let source = fx.file("Notes.txt", b"before");
    *writer.0.lock().unwrap() = Some(source.clone());
    let error = fx.protect_with(&source, None, OriginalPolicy::Delete, password()).unwrap_err();
    assert!(matches!(error.code, ErrorCode::SourceChanged | ErrorCode::VerificationFailed), "{error}");
    assert_eq!(fs::read(&source).unwrap(), b"saved while protecting");
    assert!(!fx.share.join("Notes.txt.lwfile").exists());
    assert!(fx.ctx.journal.list().unwrap().is_empty());
}

#[test]
fn passwords_and_display_names_are_checked_first() {
    let fx = Fx::new();
    let source = fx.file("Passport.pdf", PASSPORT);
    // A password's strength is the user's choice, but an empty one is no password.
    let empty = fx.protect_with(&source, None, OriginalPolicy::Delete, Secret::from_string(String::new()));
    assert_eq!(empty.unwrap_err().code, ErrorCode::InvalidSelection);
    for stem in ["a:b", "con", "x.lockwell-tmp-1", ""] {
        let error = fx.protect_with(&source, Some(stem), OriginalPolicy::Delete, password()).unwrap_err();
        assert!(matches!(error.code, ErrorCode::InvalidSelection | ErrorCode::InvalidDescriptor), "{stem}: {error}");
    }
    let unconfirmed = protect_file(
        &fx.ctx,
        ProtectFileRequest {
            source: source.clone(),
            password: password(),
            confirmation: password(),
            original: OriginalPolicy::Delete,
            display_stem: None,
            acknowledged_quiescence: false,
            reminder: None,
        },
        &mut NoProgress,
        &CancelToken::new(),
    );
    assert_eq!(unconfirmed.unwrap_err().code, ErrorCode::InvalidSelection);
    assert_eq!(fs::read(&source).unwrap(), PASSPORT);
    assert_eq!(fx.names(), ["Passport.pdf"]);
}

#[test]
fn unlock_mounts_only_the_content_folder_and_opens_the_file() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), Some("Document")).launcher;
    let session = fx.unlock(&launcher, true).unwrap();
    assert_eq!(session.kind, ItemKind::File);
    assert_eq!(fx.ctl.mount_roots(), [Some("content".to_string())]);
    assert_eq!(session.primary_file, Some(session.mount_point.join("Passport.pdf")));
    assert_eq!(session.notice, None);
    assert_eq!(*fx.platform.opened_files.lock().unwrap(), [session.mount_point.join("Passport.pdf")]);
    assert!(fx.platform.opened.lock().unwrap().is_empty(), "only the file opens");
    assert!(!inspect_item(&fx.ctx, &launcher).unwrap().claim.is_free());
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    fx.idle(&launcher);

    // Without opening, nothing starts.
    let session = fx.unlock(&launcher, false).unwrap();
    assert!(session.primary_file.is_some());
    assert_eq!(fx.platform.opened_files.lock().unwrap().len(), 1);
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
}

#[test]
fn programs_and_scripts_open_their_folder_instead() {
    let fx = Fx::new();
    for name in ["setup.exe", "tool.ps1", "notes.js"] {
        let launcher = fx.protect(&fx.file(name, b"synthetic program"), None).launcher;
        let session = fx.unlock(&launcher, true).unwrap();
        assert_eq!(session.primary_file, Some(session.mount_point.join(name)), "{name}");
        assert!(session.notice.as_deref().is_some_and(|n| n.contains("programs or scripts")), "{name}");
        assert_eq!(fx.platform.opened.lock().unwrap().last(), Some(&session.mount_point), "{name}");
        assert!(fx.platform.opened_files.lock().unwrap().is_empty(), "{name}: never started");
        assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    }
}

#[test]
fn opening_an_unlocked_item_again_follows_the_same_rules() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    let session = fx.unlock(&launcher, false).unwrap();
    let target = session.reopen_target();
    let primary = session.primary_file.clone().unwrap();
    // The mock mount shows nothing, so the file isn't there: its folder opens instead.
    let notice = reopen_item(&fx.ctx, &target, true).unwrap();
    assert!(notice.is_some_and(|n| n.contains("isn't in its unlocked folder")));
    assert_eq!(*fx.platform.opened.lock().unwrap(), std::slice::from_ref(&session.mount_point));
    assert!(fx.platform.opened_files.lock().unwrap().is_empty());
    // A real mount shows the file: it opens with its default app, and only the file opens.
    fs::write(&primary, PASSPORT).unwrap();
    assert_eq!(reopen_item(&fx.ctx, &target, true).unwrap(), None);
    assert_eq!(*fx.platform.opened_files.lock().unwrap(), std::slice::from_ref(&primary));
    assert_eq!(fx.platform.opened.lock().unwrap().len(), 1);
    // Without opening, nothing starts.
    assert_eq!(reopen_item(&fx.ctx, &target, false).unwrap(), None);
    assert_eq!(fx.platform.opened_files.lock().unwrap().len(), 1);
    assert_eq!(fx.platform.opened.lock().unwrap().len(), 1);
    // A folder in the file's place is never opened as the file.
    fs::remove_file(&primary).unwrap();
    fs::create_dir(&primary).unwrap();
    assert!(reopen_item(&fx.ctx, &target, true).unwrap().is_some());
    assert_eq!(fx.platform.opened_files.lock().unwrap().len(), 1);
    assert_eq!(fx.platform.opened.lock().unwrap().len(), 2);
    fs::remove_dir(&primary).unwrap();
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));

    // A program on the mount never starts: its folder opens, with the notice.
    let launcher = fx.protect(&fx.file("setup.exe", b"synthetic program"), None).launcher;
    let session = fx.unlock(&launcher, false).unwrap();
    let program = session.primary_file.clone().unwrap();
    fs::write(&program, b"synthetic program").unwrap();
    let notice = reopen_item(&fx.ctx, &session.reopen_target(), true).unwrap();
    assert!(notice.is_some_and(|n| n.contains("programs or scripts")));
    assert_eq!(fx.platform.opened.lock().unwrap().last(), Some(&session.mount_point));
    assert_eq!(fx.platform.opened_files.lock().unwrap().len(), 1, "never started");
    fs::remove_file(&program).unwrap();
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    fx.idle(&launcher);
}

#[test]
fn lock_is_refused_while_a_file_is_open_and_edits_are_kept() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    let session = fx.unlock(&launcher, false).unwrap();
    // An editor saves by writing a temp file and renaming it over the file, and leaves a lock
    // file next to it.
    fx.edit(&launcher, |engine, handle| {
        engine.write_vault_file(handle, "content/~Passport.tmp", b"edited passport").unwrap();
        engine.write_vault_file(handle, "content/Passport.pdf", b"edited passport").unwrap();
        engine.remove_vault_item(handle, "content/~Passport.tmp").unwrap();
        engine.write_vault_file(handle, "content/~$Passport.pdf", b"lock file").unwrap();
    });
    fx.ctl.set_unmount_report(CloseReport::OpenHandles);
    let LockResult::Busy { session, error } = lock(&fx.ctx, session) else { panic!("a file is open") };
    assert_eq!(error.code, ErrorCode::OpenHandles);
    session.verify_claim().unwrap();
    fx.ctl.set_unmount_report(CloseReport::Clean);
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    let vault = fx.vault(&launcher);
    assert_eq!(MockEngine::stored_file(&vault, "content/Passport.pdf").unwrap(), b"edited passport");
    assert_eq!(MockEngine::stored_file(&vault, "content/~$Passport.pdf").unwrap(), b"lock file");
    fx.idle(&launcher);
}

#[test]
fn a_missing_file_still_unlocks_but_isnt_restored() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    fx.edit(&launcher, |engine, handle| {
        engine.write_vault_file(handle, "content/Renamed by the user.pdf", PASSPORT).unwrap();
        engine.remove_vault_item(handle, "content/Passport.pdf").unwrap();
    });
    let session = fx.unlock(&launcher, true).unwrap();
    assert_eq!(session.primary_file, None);
    assert!(session.notice.as_deref().is_some_and(|n| n.contains("isn't in its unlocked folder")));
    assert_eq!(
        *fx.platform.opened.lock().unwrap(),
        std::slice::from_ref(&session.mount_point),
        "the folder opens instead"
    );
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    let error = fx.restore(&launcher, None, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::PayloadMissing, "{error}");
    assert!(!error.message.contains("Renamed"), "{error}");
    assert_eq!(fx.names(), [RESERVED_DATA_DIR, "Passport.pdf.lwfile"]);
    fx.idle(&launcher);
}

#[test]
fn wrong_passwords_and_damaged_metadata_mount_nothing() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    let wrong = unlock(
        &fx.ctx,
        UnlockRequest {
            launcher: launcher.clone(),
            password: Secret::from_string("not the file password".into()),
            mode: AccessMode::ReadWrite,
            open_file_manager: true,
        },
    );
    assert_eq!(wrong.err().unwrap().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    fx.edit(&launcher, |engine, handle| {
        engine
            .write_vault_file(
                handle,
                ITEM_METADATA_PATH,
                br#"{"schemaVersion":2,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1}"#,
            )
            .unwrap();
    });
    assert_eq!(fx.unlock(&launcher, true).err().unwrap().code, ErrorCode::UnsupportedFormat);
    assert_eq!(fx.restore(&launcher, None, false).unwrap_err().code, ErrorCode::UnsupportedFormat);
    fx.edit(&launcher, |engine, handle| engine.remove_vault_item(handle, ITEM_METADATA_PATH).unwrap());
    assert_eq!(fx.unlock(&launcher, true).err().unwrap().code, ErrorCode::UnsupportedFormat);
    assert!(fx.ctl.mount_roots().is_empty(), "nothing was mounted");
    assert!(fx.platform.opened.lock().unwrap().is_empty() && fx.platform.opened_files.lock().unwrap().is_empty());
    fx.idle(&launcher);
}

#[test]
fn restore_uses_the_original_name_and_keeps_every_extra_file() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), Some("Document")).launcher;
    fx.edit(&launcher, |engine, handle| {
        engine.write_vault_file(handle, "content/Passport.pdf", b"edited passport").unwrap();
        engine.write_vault_file(handle, "content/~$Passport.pdf", b"lock file").unwrap();
        engine.write_vault_file(handle, "content/Old versions/v1.pdf", b"first version").unwrap();
    });
    let outcome = fx.restore(&launcher, None, true).unwrap();
    assert_eq!(outcome.restored, fx.share.join("Passport.pdf"));
    assert_eq!(fs::read(&outcome.restored).unwrap(), b"edited passport");
    let extras = fx.share.join("Passport.pdf.lockwell-extra-files");
    assert_eq!(outcome.extra_files.as_deref(), Some(extras.as_path()));
    assert_eq!(fs::read(extras.join("~$Passport.pdf")).unwrap(), b"lock file");
    assert_eq!(fs::read(extras.join("Old versions").join("v1.pdf")).unwrap(), b"first version");
    assert_eq!(outcome.package, PackageDisposition::Deleted);
    assert_eq!(fx.names(), ["Passport.pdf", "Passport.pdf.lockwell-extra-files"]);
    assert!(fx.ctx.journal.list().unwrap().is_empty());
}

#[test]
fn restore_never_replaces_anything_and_keeps_the_package_when_asked() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    fx.edit(&launcher, |engine, handle| engine.write_vault_file(handle, "content/~$Passport.pdf", b"lock").unwrap());
    // The extra-files folder name is taken: nothing happens.
    let taken = fx.share.join("Passport.pdf.lockwell-extra-files");
    fs::create_dir(&taken).unwrap();
    fs::write(taken.join("mine.txt"), b"someone else's").unwrap();
    assert_eq!(fx.restore(&launcher, None, true).unwrap_err().code, ErrorCode::DestinationExists);
    assert_eq!(fs::read(taken.join("mine.txt")).unwrap(), b"someone else's");
    fx.idle(&launcher);
    // The destination name is taken: nothing happens.
    fx.file("Copy.pdf", b"another file");
    assert_eq!(fx.restore(&launcher, Some("Copy.pdf"), false).unwrap_err().code, ErrorCode::DestinationExists);
    assert_eq!(fs::read(fx.share.join("Copy.pdf")).unwrap(), b"another file");
    fx.idle(&launcher);
    // A free name: the file and its extra files come back and the package stays.
    let outcome = fx.restore(&launcher, Some("Restored passport.pdf"), false).unwrap();
    assert_eq!(fs::read(&outcome.restored).unwrap(), PASSPORT);
    let extras = outcome.extra_files.clone().unwrap();
    assert_eq!(extras, fx.share.join("Restored passport.pdf.lockwell-extra-files"));
    assert_eq!(fs::read(extras.join("~$Passport.pdf")).unwrap(), b"lock");
    assert!(matches!(outcome.package, PackageDisposition::Retained { .. }));
    assert_eq!(MockEngine::stored_file(&fx.vault(&launcher), "content/Passport.pdf").unwrap(), PASSPORT);
    fx.idle(&launcher);
    // Without extra files there is no extra-files folder.
    let second = fx.protect(&fx.file("Plain.txt", b"just the file"), None).launcher;
    let outcome = fx.restore(&second, None, true).unwrap();
    assert_eq!(outcome.extra_files, None);
    assert_eq!(fs::read(fx.share.join("Plain.txt")).unwrap(), b"just the file");
    assert!(!fx.share.join("Plain.txt.lockwell-extra-files").exists());
}

#[test]
fn change_password_works_for_a_file() {
    let fx = Fx::new();
    let launcher = fx.protect(&fx.file("Passport.pdf", PASSPORT), None).launcher;
    let new = || Secret::from_string("test-only replacement password".into());
    let changed = crate::rewrap::change_password(
        &fx.ctx,
        crate::rewrap::ChangePasswordRequest {
            launcher: launcher.clone(),
            old: password(),
            new: new(),
            confirmation: new(),
            reminder: None,
        },
        &mut NoProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(changed.old_password_rejected);
    assert_eq!(fx.unlock(&launcher, false).err().unwrap().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    let session = unlock(
        &fx.ctx,
        UnlockRequest {
            launcher: launcher.clone(),
            password: new(),
            mode: AccessMode::ReadOnly,
            open_file_manager: false,
        },
    )
    .unwrap();
    assert!(session.primary_file.is_some());
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    let restored = remove_protection(
        &fx.ctx,
        RemoveProtectionRequest {
            launcher: launcher.clone(),
            password: new(),
            destination_name: None,
            delete_package: true,
            acknowledged_plaintext: true,
            skip_damaged: false,
        },
        &mut NoProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(fs::read(restored.restored).unwrap(), PASSPORT);
}

/// AC-23: 2 files and a folder have their own passwords and keys. Unlocking or locking one
/// doesn't touch the others.
#[test]
fn files_and_folders_are_independent() {
    let fx = Fx::new();
    let first = fx.protect(&fx.file("First.pdf", b"first"), None);
    let second_password = || Secret::from_string("test-only second password".into());
    let second =
        fx.protect_with(&fx.file("Second.pdf", b"second"), None, OriginalPolicy::Delete, second_password()).unwrap();
    let folder = fx.share.join("Folder");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("inside.txt"), b"folder content").unwrap();
    let folder = crate::protect::protect_folder(
        &fx.ctx,
        crate::protect::ProtectRequest {
            source: folder,
            password: Secret::from_string("test-only folder password".into()),
            confirmation: Secret::from_string("test-only folder password".into()),
            original: OriginalPolicy::Delete,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        },
        &mut NoProgress,
        &CancelToken::new(),
    )
    .unwrap();
    let ids = [first.engine_vault_id, second.engine_vault_id, folder.engine_vault_id];
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
    // One password never opens another item.
    assert_eq!(fx.unlock(&second.launcher, false).err().unwrap().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert_eq!(fx.unlock(&folder.launcher, false).err().unwrap().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    let session = fx.unlock(&first.launcher, false).unwrap();
    assert!(inspect_item(&fx.ctx, &second.launcher).unwrap().claim.is_free());
    assert!(inspect_item(&fx.ctx, &folder.launcher).unwrap().claim.is_free());
    // A busy file stays unlocked, and the others stay locked.
    fx.ctl.set_unmount_report(CloseReport::OpenHandles);
    let LockResult::Busy { session, .. } = lock(&fx.ctx, session) else { panic!("busy") };
    assert!(!inspect_item(&fx.ctx, &first.launcher).unwrap().claim.is_free(), "never a false locked status");
    fx.ctl.set_unmount_report(CloseReport::Clean);
    assert!(matches!(lock(&fx.ctx, session), LockResult::Locked { .. }));
    for launcher in [&first.launcher, &second.launcher, &folder.launcher] {
        fx.idle(launcher);
    }
    assert!(
        coordination::inspect(&lockwell_descriptor::load(&first.launcher).unwrap().layout.coordination_dir)
            .unwrap()
            .is_free()
    );
}
